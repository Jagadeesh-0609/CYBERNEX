"""Opt-in, single-peer TLS relay for the isolated multi-endpoint lab."""
import argparse
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HEARTBEAT = "/api/v1/collectors/heartbeat"
BATCH = "/api/v1/events/batch"
KEY_HEADER = "X-CYBERNEX-Collector-Key"
MAX_BODY = 128 * 1024
MAX_REPLY = 64 * 1024
TIMEOUT = 10
CHANNEL = "Linux/Journal"
PROVIDER = "systemd-journald"
FIELDS = {"JournalPriority", "SystemdUnit", "SyslogIdentifier", "Transport"}
KEY_RE = re.compile(r"cnx_[A-Za-z0-9_-]{43}\Z")
NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in n for n in NETWORKS):
        raise ValueError("Only an explicit RFC1918 lab IPv4 address is supported.")
    return str(address)


def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text(encoding="ascii"))).hexdigest()


def make_certificate(host, directory, openssl):
    """Create a seven-day self-signed server leaf; no system trust changes."""
    host = private_ip(host)
    directory = Path(directory).resolve()
    executable = Path(openssl).resolve(strict=True)
    if not executable.is_file():
        raise ValueError("Supply the trusted OpenSSL executable.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    config = directory / "relay.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=leaf\n"
        "[dn]\nCN=CYBERNEX Lab Relay\n[leaf]\n"
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
        f"subjectAltName=IP:{host}\n", encoding="ascii")
    cert, key = directory / "relay-cert.pem", directory / "relay-key.pem"
    try:
        subprocess.run([str(executable), "req", "-new", "-x509", "-newkey", "rsa:2048",
                        "-sha256", "-nodes", "-days", "7", "-config", str(config),
                        "-keyout", str(key), "-out", str(cert)],
                       check=True, timeout=60, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        key.chmod(0o600)
        context = tls_context(cert, key)
        del context
        return fingerprint(cert)
    except BaseException:
        # This directory was newly created by this invocation.
        for file in (cert, key, config):
            file.unlink(missing_ok=True)
        directory.rmdir()
        raise


def tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def forward(path, key, body):
    """Fixed loopback destination; no client-supplied URL/headers, redirects or proxy."""
    conn = http.client.HTTPConnection("127.0.0.1", 8001, timeout=TIMEOUT)
    try:
        conn.request("POST", path, body=body, headers={
            KEY_HEADER: key, "Content-Type": "application/json", "Connection": "close"})
        response = conn.getresponse()
        raw = response.read(MAX_REPLY + 1)
        if len(raw) > MAX_REPLY:
            raise ValueError("Oversized upstream reply.")
        if response.status != 200:
            return response.status, None
        return 200, json.loads(raw)
    finally:
        conn.close()


def valid_payload(path, body, hostname):
    if path == HEARTBEAT:
        return body in (b"", b"{}")
    try:
        obj = json.loads(body)
        if not isinstance(obj, dict) or set(obj) != {"events"}:
            return False
        events = obj["events"]
        if not isinstance(events, list) or not 1 <= len(events) <= 50:
            return False
        for event in events:
            if not isinstance(event, dict) or set(event) != {
                "computer", "channel", "provider", "event_id", "record_id",
                "level", "event_time", "event_data"
            }:
                return False
            if (event["computer"] != hostname or event["channel"] != CHANNEL
                    or event["provider"] != PROVIDER or type(event["event_id"]) is not int
                    or event["event_id"] != 1):
                return False
            metadata = event["event_data"]
            if (not isinstance(metadata, dict) or not set(metadata) <= FIELDS
                    or not all(isinstance(v, str) and len(v) <= 255 for v in metadata.values())):
                return False
        return True  # Existing API validates the remaining types, bounds and timestamps.
    except (ValueError, TypeError, RecursionError):
        return False


class Relay(HTTPServer):
    # One lab collector, bounded servicing; do not expose a general HTTP proxy.
    allow_reuse_address = False

    def __init__(self, address, peer, key, collector_id, asset_id, hostname, context,
                 upstream=forward):
        self.peer = peer
        self.key_hash = hashlib.sha256(key.encode("ascii")).digest()
        self.collector_id = collector_id
        self.asset_id = asset_id
        self.hostname = hostname
        self.context = context
        self.upstream = upstream
        super().__init__(address, Handler)

    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(TIMEOUT)
            if addr[0] != self.peer:
                raise OSError("Peer rejected")
            wrapped = self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            wrapped.settimeout(TIMEOUT)
            try:
                wrapped.do_handshake()
            except BaseException:
                wrapped.close()
                raise
            return wrapped, addr
        except BaseException:
            sock.close()
            raise

    def handle_error(self, request, client_address):
        # Do not dump HTTP requests, key material or upstream reply bodies.
        print("Relay request failed.", flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"detail": "Request refused."})

    def reply(self, status, value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        self.close_connection = True
        if self.path not in (HEARTBEAT, BATCH):
            return self.send_error(404)
        keys = self.headers.get_all(KEY_HEADER, [])
        if (len(keys) != 1 or not KEY_RE.fullmatch(keys[0])
                or not hmac.compare_digest(hashlib.sha256(keys[0].encode("ascii")).digest(),
                                           self.server.key_hash)):
            return self.send_error(401)
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get_all("Transfer-Encoding") or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,6}", lengths[0])):
            return self.send_error(400)
        size = int(lengths[0])
        if size > MAX_BODY:
            return self.send_error(413)
        types = self.headers.get_all("Content-Type", [])
        if types != ["application/json"]:
            return self.send_error(415)
        try:
            body = self.rfile.read(size)
        except OSError:
            return
        if len(body) != size or not valid_payload(self.path, body, self.server.hostname):
            return self.send_error(400)
        try:
            status, result = self.server.upstream(self.path, keys[0], body)
            if status != 200:
                return self.send_error(401 if status == 401 else 502)
            if self.path == HEARTBEAT:
                if (not isinstance(result, dict) or result.get("id") != self.server.collector_id
                        or result.get("asset_id") != self.server.asset_id
                        or result.get("is_active") is not True):
                    return self.send_error(502)
                result = {"id": result["id"], "asset_id": result["asset_id"], "status": result.get("status")}
            else:
                if not isinstance(result, dict) or result.get("collector_id") != self.server.collector_id:
                    return self.send_error(502)
                accepted, duplicates = result.get("accepted"), result.get("duplicates")
                if (type(accepted) is not int or type(duplicates) is not int
                        or min(accepted, duplicates) < 0
                        or accepted + duplicates != len(json.loads(body)["events"])):
                    return self.send_error(502)
                result = {"collector_id": result["collector_id"], "accepted": accepted, "duplicates": duplicates}
        except (OSError, ValueError, TypeError, http.client.HTTPException):
            return self.send_error(502)
        self.reply(200, result)


def run_relay(args):
    host, peer = private_ip(args.bind), private_ip(args.peer)
    if host == peer or not 1024 <= args.port <= 65535 or args.port in (3306, 5173, 8001):
        raise ValueError("Use distinct private IPs and a dedicated relay port.")
    if not 1 <= args.collector_id <= 2147483647 or not 1 <= args.asset_id <= 2147483647:
        raise ValueError("Use the new Linux collector and asset IDs.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,254}", args.hostname):
        raise ValueError("Invalid registered hostname.")
    context = tls_context(args.cert, args.key)
    key = getpass.getpass("New Linux collector API key (not the Windows key): ")
    if not KEY_RE.fullmatch(key):
        raise ValueError("Invalid collector key format.")
    status, result = forward(HEARTBEAT, key, b"{}")
    if (status != 200 or not isinstance(result, dict) or result.get("id") != args.collector_id
            or result.get("asset_id") != args.asset_id or result.get("is_active") is not True):
        raise ValueError("New collector/asset identity not verified; relay not started.")
    with Relay((host, args.port), peer, key, args.collector_id, args.asset_id,
               args.hostname, context) as server:
        del key
        print(f"Lab TLS relay listening on {host}:{args.port}; only {peer}, collector {args.collector_id}.")
        print("Only heartbeat and Linux journal metadata batch routes. Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            print("Relay stopped.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    cert = sub.add_parser("certificate")
    cert.add_argument("--bind", required=True)
    cert.add_argument("--directory", required=True, type=Path)
    cert.add_argument("--openssl", required=True, type=Path)
    run = sub.add_parser("run")
    for key in ("bind", "peer", "hostname", "cert", "key"):
        run.add_argument("--" + key, required=True)
    run.add_argument("--port", type=int, default=8443)
    run.add_argument("--collector-id", type=int, required=True)
    run.add_argument("--asset-id", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.mode == "certificate":
            print("Certificate SHA-256:", make_certificate(args.bind, args.directory, args.openssl))
            print("Transfer relay-cert.pem only. Never transfer relay-key.pem.")
        else:
            run_relay(args)
    except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        parser.exit(1, f"Relay stopped: {exc.__class__.__name__}: {exc}\n")


if __name__ == "__main__":
    main()
