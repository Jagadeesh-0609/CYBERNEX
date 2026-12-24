#!/usr/bin/env python3
"""CYBERNEX lab Linux journal metadata collector, stdlib only, no sudo required."""
import argparse
import datetime as dt
try:
    import fcntl
except ImportError:  # Allow platform-neutral unit tests on Windows.
    fcntl = None
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import time

KEY_HEADER = "X-CYBERNEX-Collector-Key"
HEARTBEAT = "/api/v1/collectors/heartbeat"
BATCH = "/api/v1/events/batch"
CHANNEL = "Linux/Journal"
PROVIDER = "systemd-journald"
KEY_RE = re.compile(r"cnx_[A-Za-z0-9_-]{43}\Z")
FIELDS = {"JournalPriority": "PRIORITY", "SystemdUnit": "_SYSTEMD_UNIT",
          "SyslogIdentifier": "SYSLOG_IDENTIFIER", "Transport": "_TRANSPORT"}
MAX_CURSOR = 4096


def convert(entry, hostname):
    cursor = entry.get("__CURSOR")
    micros = entry.get("__REALTIME_TIMESTAMP")
    if not isinstance(cursor, str) or not 1 <= len(cursor) <= MAX_CURSOR:
        raise ValueError("Missing or invalid journal cursor.")
    if not isinstance(micros, str) or not re.fullmatch(r"[0-9]{1,18}", micros):
        raise ValueError("Missing or invalid journal timestamp.")
    timestamp = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=int(micros))
    metadata = {}
    for target, source in FIELDS.items():
        value = entry.get(source)
        if target == "SystemdUnit" and not isinstance(value, str):
            value = entry.get("_SYSTEMD_USER_UNIT")
        if isinstance(value, str):
            metadata[target] = value[:255]
    priority = metadata.get("JournalPriority", "")
    level = {"0": 1, "1": 1, "2": 1, "3": 2, "4": 3, "5": 4, "6": 4, "7": 5}.get(priority, 0)
    record = int.from_bytes(hashlib.sha256(cursor.encode()).digest()[:8], "big") & ((1 << 63) - 1)
    return cursor, {"computer": hostname, "channel": CHANNEL, "provider": PROVIDER,
                    "event_id": 1, "record_id": record, "level": level,
                    "event_time": timestamp.isoformat(), "event_data": metadata}


def journal_command(cursor):
    cmd = ["journalctl", "--no-pager", "--output=json",
           "--output-fields=PRIORITY,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,SYSLOG_IDENTIFIER,_TRANSPORT"]
    if cursor is None:
        cmd += ["--lines=50"]
    else:
        # '+' selects earliest unseen entries, not newest (systemd supporting +N).
        cmd += ["--after-cursor=" + cursor, "--lines=+50"]
    return cmd


def read_journal(cursor, hostname):
    result = subprocess.run(journal_command(cursor), capture_output=True, check=True, timeout=30)
    lines = result.stdout.splitlines()
    if len(lines) > 50 or len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError("Unexpected journal batch size.")
    return [convert(json.loads(line), hostname) for line in lines if line.strip()]


def client_context(cert, expected):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("Provide the 64-digit certificate SHA-256 from Windows.")
    pem = Path(cert).read_text(encoding="ascii")
    # Reject a multi-cert bundle: exactly one pinned server certificate.
    if pem.count("-----BEGIN CERTIFICATE-----") != 1 or pem.count("-----END CERTIFICATE-----") != 1:
        raise ValueError("Expected a single relay certificate.")
    actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    if actual != expected.lower():
        raise ValueError("Certificate fingerprint mismatch.")
    # No system CA fallback. The expected peer IP must match the certificate SAN.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=pem)
    return context


class Client:
    def __init__(self, host, port, cert, fingerprint, key, collector_id, asset_id):
        addr = ipaddress.IPv4Address(host)
        if not any(addr in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("Use the private VMware host IPv4 address.")
        if not 1024 <= port <= 65535 or not KEY_RE.fullmatch(key):
            raise ValueError("Invalid relay port or collector key.")
        self.host, self.port, self.key = str(addr), port, key
        self.context = client_context(cert, fingerprint)
        self.collector_id, self.asset_id = collector_id, asset_id

    def request(self, path, payload):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=15)
        try:
            conn.request("POST", path, json.dumps(payload, separators=(",", ":")).encode(),
                         headers={KEY_HEADER: self.key, "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError(f"Relay HTTP status {response.status}.")
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError("Oversized relay reply.")
            return json.loads(body)
        finally:
            conn.close()

    def heartbeat(self):
        reply = self.request(HEARTBEAT, {})
        if (not isinstance(reply, dict) or reply.get("id") != self.collector_id
                or reply.get("asset_id") != self.asset_id or reply.get("status") != "online"):
            raise ValueError("Wrong or unverified collector identity.")

    def send(self, events):
        reply = self.request(BATCH, {"events": events})
        if not isinstance(reply, dict) or reply.get("collector_id") != self.collector_id:
            raise ValueError("Wrong collector receipt.")
        accepted, duplicates = reply.get("accepted"), reply.get("duplicates")
        if (type(accepted) is not int or type(duplicates) is not int
                or min(accepted, duplicates) < 0 or accepted + duplicates != len(events)):
            raise ValueError("Incomplete receipt; checkpoint unchanged.")
        return accepted, duplicates


class Checkpoint:
    def __init__(self, directory, collector_id, asset_id, hostname):
        if fcntl is None:
            raise ValueError("Linux checkpoint locking requires fcntl.")
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("State directory must be private, owned and not a symlink.")
        self.identity = {"collector_id": collector_id, "asset_id": asset_id, "hostname": hostname}
        self.path = self.directory / f"collector-{collector_id}.json"
        lock = self.path.with_suffix(".lock")
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("State lock must be private and owned.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.lock = fd
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        os.close(self.lock)

    def load(self):
        if not self.path.exists() and not self.path.is_symlink():
            return None
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 8192:
            raise ValueError("Unsafe checkpoint file.")
        data = json.loads(self.path.read_text())
        if not isinstance(data, dict) or data.get("identity") != self.identity:
            raise ValueError("Checkpoint belongs to another endpoint.")
        cursor = data.get("cursor")
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= MAX_CURSOR:
            raise ValueError("Invalid checkpoint cursor.")
        return cursor

    def save(self, cursor):
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".checkpoint-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"identity": self.identity, "cursor": cursor}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
        finally:
            Path(name).unlink(missing_ok=True)


def poll(client, checkpoint, hostname, reader=read_journal):
    client.heartbeat()
    batch = reader(checkpoint.load(), hostname)
    if not batch:
        return 0, 0
    accepted, duplicates = client.send([event for _, event in batch])
    checkpoint.save(batch[-1][0])
    return accepted, duplicates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--collector-id", type=int, required=True)
    parser.add_argument("--asset-id", type=int, required=True)
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/cybernex-linux")
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if fcntl is None:
        parser.error("Run this collector on Linux.")
    if os.geteuid() == 0:
        parser.error("Run as your normal authorized Linux user; no root collector.")
    if not (5 <= args.interval <= 300 and 1 <= args.collector_id <= 2147483647
            and 1 <= args.asset_id <= 2147483647):
        parser.error("Invalid interval or new endpoint IDs.")
    hostname = socket.gethostname()
    try:
        key = getpass.getpass("New Linux collector API key: ")
        client = Client(args.host, args.port, args.cert, args.sha256, key,
                        args.collector_id, args.asset_id)
        del key
        state = Checkpoint(args.state_dir, args.collector_id, args.asset_id, hostname)
        try:
            print(f"Linux journal metadata collector: {hostname} / {args.collector_id}", flush=True)
            while True:
                accepted, duplicates = poll(client, state, hostname)
                print(f"Heartbeat online; Accepted={accepted}, Duplicates={duplicates}", flush=True)
                if args.once:
                    break
                time.sleep(args.interval)
        finally:
            state.close()
    except KeyboardInterrupt:
        print("Collector stopped.")
    except (ValueError, OSError, OverflowError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        # No keys, raw journal data, cursor or HTTP bodies in diagnostics.
        parser.exit(1, f"Collector stopped: {type(exc).__name__}; no unacknowledged checkpoint advanced.\n")


if __name__ == "__main__":
    main()
