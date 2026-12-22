from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import SecurityEvent
from app.models.alert import DetectionAlert
from app.windows_rules import scan_windows

AUDIT = "Microsoft-Windows-Security-Auditing"
LOG = "Microsoft-Windows-Eventlog"
NOW = datetime(2026, 1, 2, 12)
CASES = [(4720, AUDIT, "CNX-003", "medium"),
         (4726, AUDIT, "CNX-004", "medium"),
         (4740, AUDIT, "CNX-005", "medium"),
         (1102, LOG, "CNX-006", "critical")]


@pytest.fixture
def lab(soc_api, collector_factory):
    _, engine = soc_api
    assert engine.dialect.name == "sqlite"
    registration, _ = collector_factory()
    collector = registration["collector"]

    def insert(code, provider, serial=1, cid=None, **changes):
        data = dict(collector_id=cid or collector["id"], event_id=code,
                    record_id=serial, fingerprint=f"{serial:064x}", level=0,
                    computer="test-endpoint-1", channel="Security", provider=provider,
                    event_time=NOW, received_at=NOW,
                    event_data={"TargetUserName": "test-user"})
        data.update(changes)
        with Session(engine) as db, db.begin():
            row = SecurityEvent(**data)
            db.add(row)
            db.flush()
            return row.id

    def run():
        with Session(engine) as db, db.begin():
            return scan_windows(db, now=NOW.replace(tzinfo=timezone.utc))

    return insert, run, collector


@pytest.mark.parametrize("code,provider,rule,severity", CASES)
def test_trigger_and_replay(lab, soc_api, code, provider, rule, severity):
    insert, run, collector = lab
    event_id = insert(code, provider)
    assert run()[rule]["created"] == 1
    assert run()[rule]["created"] == 0
    with Session(soc_api[1]) as db:
        alert = db.scalars(select(DetectionAlert)).one()
        assert (alert.rule_id, alert.severity) == (rule, severity)
        assert alert.trigger_id == event_id and alert.evidence_ids == [event_id]
        assert alert.asset_id == collector["asset_id"]
        assert alert.triggered_at == NOW
        assert alert.target == ("Windows Security log" if code == 1102 else "test-user")


@pytest.mark.parametrize("code,provider,rule,severity", CASES)
def test_missing_fields(lab, soc_api, code, provider, rule, severity):
    insert, run, _ = lab
    insert(code, provider, event_data={})
    assert run()[rule]["created"] == 1
    with Session(soc_api[1]) as db:
        alert = db.scalars(select(DetectionAlert)).one()
        assert alert.target == ("Windows Security log" if code == 1102 else "(unknown account)")


@pytest.mark.parametrize("code,provider,channel", [
    (1102, AUDIT, "Security"), (4720, LOG, "Security"),
    (4726, AUDIT, "System"), (4740, AUDIT, "Application"),
    (4624, AUDIT, "Security"), (4625, AUDIT, "Security"),
])
def test_unrelated_events(lab, code, provider, channel):
    insert, run, _ = lab
    insert(code, provider, channel=channel)
    assert sum(x["created"] for x in run().values()) == 0


def test_two_collectors_one_asset(lab, collector_factory):
    insert, run, first = lab
    other, _ = collector_factory(first["asset_id"], "second")
    insert(4720, AUDIT)
    insert(4720, AUDIT, cid=other["collector"]["id"])
    assert run()["CNX-003"]["created"] == 1


def test_two_assets(lab, collector_factory):
    insert, run, _ = lab
    other, _ = collector_factory(name="second")
    insert(4720, AUDIT)
    insert(4720, AUDIT, cid=other["collector"]["id"])
    assert run()["CNX-003"]["created"] == 2


def test_late_event_and_future_event(lab):
    insert, run, _ = lab
    insert(4740, AUDIT, event_time=NOW+timedelta(minutes=1))
    assert run()["CNX-005"]["created"] == 0
    insert(4740, AUDIT, serial=2, event_time=NOW-timedelta(days=1))
    assert run()["CNX-005"]["created"] == 1


def test_api_evidence(lab, soc_api, headers_for):
    insert, run, _ = lab
    ids = {rule: insert(code, provider, serial=code) for code, provider, rule, _ in CASES}
    run()
    response = soc_api[0].get("/api/v1/alerts", headers=headers_for("analyst"))
    assert response.status_code == 200
    assert len(response.json()) == 4
    assert {a["rule_id"]: a["evidence_ids"][0] for a in response.json()} == ids


def test_batch_to_alerts(soc_api, collector_factory, event_factory, headers_for):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    _, headers = collector_factory()
    events = [event_factory(record_id=code, event_id=code, provider=provider,
                            event_time="2026-01-01T00:00:00Z", event_data={})
              for code, provider, _, _ in CASES]
    for count in (4, 0):
        r = client.post("/api/v1/events/batch", headers=headers, json={"events": events})
        assert r.status_code == 200 and r.json()["accepted"] == count
        with Session(engine) as db, db.begin():
            assert sum(v["created"] for v in scan_windows(db, NOW).values()) == count
    r = client.get("/api/v1/alerts", headers=headers_for("viewer"))
    assert r.status_code == 200 and len(r.json()) == 4
    assert {a["rule_id"] for a in r.json()} == {case[2] for case in CASES}
