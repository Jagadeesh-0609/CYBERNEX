"""Synthetic isolated regression tests; actual TLS sockets are local test-only."""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import threading

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import remote_collection as relay
from app.models import SecurityEvent, Collector

spec = importlib.util.spec_from_file_location(
    "linux_collector", Path(__file__).resolve().parents[2] / "collectors/linux/collector.py")
linux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linux)

KEY = "cnx_" + "A" * 43
HOST = "nirvana"


def entry(cursor="s=one", **values):
    return {"__CURSOR": cursor, "__REALTIME_TIMESTAMP": "1760000000123456",
            "PRIORITY": "3", "SYSLOG_IDENTIFIER": "lab", "MESSAGE": "private message",
            "_CMDLINE": "private process argument", **values}


def event(**overrides):
    result = linux.convert(entry(), HOST)[1]
    result.update(overrides)
    return result


def test_metadata_and_stability():
    cursor, value = linux.convert(entry(), HOST)
    assert cursor == "s=one"
    assert value["record_id"] == int.from_bytes(hashlib.sha256(cursor.encode()).digest()[:8], "big") & ((1 << 63) - 1)
    assert value["event_time"].endswith(".123456+00:00")
    assert value["level"] == 2
    assert value["event_data"] == {"JournalPriority": "3", "SyslogIdentifier": "lab"}
    assert linux.convert(entry(), HOST)[1] == value
    assert linux.convert(entry("next"), HOST)[1]["record_id"] != value["record_id"]


@pytest.mark.parametrize("values", [{"__CURSOR": None}, {"__REALTIME_TIMESTAMP": "bad"},
                                     {"__CURSOR": "x" * 4097}])
def test_invalid_entry(values):
    with pytest.raises(ValueError):
        linux.convert({**entry(), **values}, HOST)


def test_journal_command():
    assert "--lines=50" in linux.journal_command(None)
    assert "--lines=+50" in linux.journal_command("s=one")
    assert "--after-cursor=s=one" in linux.journal_command("s=one")
    assert not any("MESSAGE" in arg for arg in linux.journal_command(None))


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1", "8.8.8.8", "::1", "169.254.1.1"])
def test_no_wildcard_public_or_loopback_bind(address):
    with pytest.raises(ValueError):
        relay.private_ip(address)


def test_allowed_addresses():
    assert relay.private_ip("192.168.52.1") == "192.168.52.1"
    assert relay.private_ip("172.16.0.1") == "172.16.0.1"
    assert relay.private_ip("10.0.0.1") == "10.0.0.1"


@pytest.mark.parametrize("changes", [
    {"computer": "other"}, {"provider": "Windows"}, {"channel": "Security"},
    {"event_id": 4625}, {"event_id": True}, {"event_data": {"Message": "secret"}},
    {"event_data": {"JournalPriority": ["bad"]}}, {"extra": 1}
])
def test_relay_rejects_out_of_scope_events(changes):
    assert not relay.valid_payload(relay.BATCH, json.dumps({"events": [event(**changes)]}).encode(), HOST)


def test_relay_payload_limits():
    assert relay.valid_payload(relay.HEARTBEAT, b"{}", HOST)
    assert not relay.valid_payload(relay.HEARTBEAT, b'{"foo":1}', HOST)
    assert relay.valid_payload(relay.BATCH, json.dumps({"events": [event()]}).encode(), HOST)
    assert not relay.valid_payload(relay.BATCH, json.dumps({"events": [event()] * 51}).encode(), HOST)
    assert not relay.valid_payload(relay.BATCH, b"[]", HOST)


class FakeState:
    def __init__(self):
        self.cursor = None
    def load(self):
        return self.cursor
    def save(self, value):
        self.cursor = value


class FakeClient:
    def __init__(self, fail=False):
        self.fail = fail
    def heartbeat(self):
        pass
    def send(self, events):
        if self.fail:
            raise ValueError("receipt refused")
        return len(events), 0


def test_checkpoint_only_after_receipt():
    state = FakeState()
    batch = [linux.convert(entry(), HOST)]
    with pytest.raises(ValueError):
        linux.poll(FakeClient(True), state, HOST, lambda *_: batch)
    assert state.cursor is None
    assert linux.poll(FakeClient(), state, HOST, lambda *_: batch) == (1, 0)
    assert state.cursor == "s=one"


@pytest.mark.skipif(os.name != "posix", reason="Linux checkpoint lock test")
def test_real_checkpoint_atomic_and_exclusive(tmp_path):
    state = linux.Checkpoint(tmp_path / "state", 5, 6, HOST)
    try:
        assert state.load() is None
        with pytest.raises(BlockingIOError):
            linux.Checkpoint(tmp_path / "state", 5, 6, HOST)
        state.save("cursor")
        assert state.load() == "cursor"
    finally:
        state.close()
    other = linux.Checkpoint(tmp_path / "state", 5, 7, HOST)
    try:
        with pytest.raises(ValueError):
            other.load()
    finally:
        other.close()


@pytest.fixture
def cert(tmp_path, monkeypatch):
    openssl = shutil.which("openssl")
    if not openssl and os.name == "nt":
        candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/usr/bin/openssl.exe"
        if candidate.is_file():
            openssl = str(candidate)
    if not openssl:
        pytest.skip("Native OpenSSL executable not available")
    # Loopback only for test; production CLI refuses it.
    monkeypatch.setattr(relay, "private_ip", lambda value: value)
    directory = tmp_path / "certs"
    pin = relay.make_certificate("127.0.0.1", directory, openssl)
    return directory / "relay-cert.pem", directory / "relay-key.pem", pin


def test_cert_pin(cert):
    cert_path, _, pin = cert
    ctx = linux.client_context(cert_path, pin)
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
    with pytest.raises(ValueError):
        linux.client_context(cert_path, "0" * 64)


def test_real_tls_two_endpoints_and_auth(cert, soc_api, collector_factory,
                                         asset_factory, event_factory, headers_for):
    api, engine = soc_api
    windows_asset = asset_factory()
    _, windows_headers = collector_factory(windows_asset["id"], "windows")
    # Register a distinct Linux asset using existing admin authorization.
    linux_asset = asset_factory(hostname=HOST, os_family="linux")
    registration, _ = collector_factory(linux_asset["id"], "linux")
    cid = registration["collector"]["id"]
    key = registration["api_key"]
    assert api.post(relay.BATCH, headers=windows_headers, json={"events": [event_factory()]}).status_code == 200
    def upstream(path, supplied_key, body):
        response = api.post(path, headers={relay.KEY_HEADER: supplied_key, "Content-Type": "application/json"}, content=body)
        return response.status_code, response.json()
    cert_path, key_path, pin = cert
    ctx = linux.client_context(cert_path, pin)
    server = relay.Relay(("127.0.0.1", 0), "127.0.0.1", key, cid, linux_asset["id"], HOST,
                         relay.tls_context(cert_path, key_path), upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(path, payload, supplied=key):
        conn = http.client.HTTPSConnection("127.0.0.1", server.server_port, context=ctx, timeout=5)
        try:
            conn.request("POST", path, json.dumps(payload).encode(),
                         headers={relay.KEY_HEADER: supplied, "Content-Type": "application/json"})
            reply = conn.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()
    try:
        assert request(relay.HEARTBEAT, {}) == (200, {"id": cid, "asset_id": linux_asset["id"], "status": "online"})
        assert request("/api/v1/assets", {})[0] == 404
        assert request(relay.HEARTBEAT, {}, windows_headers[relay.KEY_HEADER])[0] == 401
        assert request(relay.BATCH, {"events": [event(computer="wrong")]})[0] == 400
        assert request(relay.BATCH, {"events": [event()]}) == (200, {"collector_id": cid, "accepted": 1, "duplicates": 0})
        assert request(relay.BATCH, {"events": [event()]}) == (200, {"collector_id": cid, "accepted": 0, "duplicates": 1})
        with Session(engine) as db:
            rows = db.scalars(select(SecurityEvent)).all()
            assert len(rows) == 2
            assert {db.get(Collector, row.collector_id).asset_id for row in rows} == {windows_asset["id"], linux_asset["id"]}
            assert db.get(Collector, cid).is_active
        assert api.post(f"/api/v1/collectors/{cid}/revoke", headers=headers_for("admin")).status_code == 200
        assert request(relay.HEARTBEAT, {})[0] == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
