"""Synthetic SQLite-only tests for CNX-002 with the CYBERNEX fixtures."""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cnx002 import scan_success
from app.detection import PROVIDER, scan
from app.models import SecurityEvent
from app.models.alert import DetectionAlert

START = datetime(2026, 1, 1)
NOW = START + timedelta(hours=1)
DATA = dict(TargetUserName="lab", TargetDomainName="TEST", IpAddress="192.0.2.4", LogonType="3")


@pytest.fixture
def lab(soc_api, collector_factory):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    reg, headers = collector_factory()
    cid = reg["collector"]["id"]

    def put(times, code=4625, data=None, collector=None, **changes):
        with Session(engine) as db, db.begin():
            for sec in times:
                rid = sec * 10000 + code
                fields = dict(collector_id=collector or cid, event_id=code, record_id=rid,
                              channel="Security", provider=PROVIDER, computer="test-endpoint-1",
                              level=0, fingerprint=f"{rid:064x}", received_at=NOW,
                              event_time=START + timedelta(seconds=sec),
                              event_data=DATA if data is None else data)
                fields.update(changes)
                db.add(SecurityEvent(**fields))

    def detect(**options):
        with Session(engine) as db, db.begin():
            return scan_success(db, now=NOW, **options)["created"]

    return put, detect, headers


@pytest.mark.parametrize("end,count", [(300, 1), (301, 0), (4, 0), (3601, 0)])
def test_time_window(lab, end, count):
    put, detect, _ = lab
    put([end], 4624)  # Later event arrives first.
    put(range(5))
    assert detect() == count
    assert detect() == 0


@pytest.mark.parametrize("change", [
    {"TargetUserName": "other"}, {"TargetDomainName": "other"},
    {"IpAddress": "192.0.2.5"}, {"LogonType": "10"},
])
def test_distinct_identity(lab, change):
    put, detect, _ = lab
    put(range(5))
    put([6], 4624, DATA | change)
    assert detect() == 0


@pytest.mark.parametrize("change", [
    {"IpAddress": "-"}, {"IpAddress": "invalid"}, {"IpAddress": "127.0.0.1"},
    {"IpAddress": "0.0.0.0"}, {"TargetUserName": "-"}, {"LogonType": "2"},
])
def test_unusable_context(lab, change):
    put, detect, _ = lab
    put(range(5), data=DATA | change)
    put([6], 4624, DATA | change)
    assert detect() == 0


def test_success_resets_failures(lab):
    put, detect, _ = lab
    put([0, 1, 2, 3, 6])
    put([4, 7], 4624)
    assert detect() == 0


def test_separate_assets(lab, collector_factory):
    put, detect, _ = lab
    other, _ = collector_factory(name="second")
    put(range(5))
    put([6], 4624, collector=other["collector"]["id"])
    assert detect() == 0


def test_configurable_threshold_and_normalization(lab):
    put, detect, _ = lab
    put(range(3), data=DATA | {"LogonType": "10"})
    put([4], 4624, DATA | {"LogonType": "10", "TargetUserName": "LAB",
                            "IpAddress": "::ffff:192.0.2.4"})
    assert detect(threshold=3, seconds=4) == 1


def test_both_rules_and_evidence(lab, soc_api):
    put, detect, _ = lab
    _, engine = soc_api
    put(range(5))
    put([6, 7], 4624)
    with Session(engine) as db, db.begin():
        assert scan(db, now=NOW)["created"] == 1
    assert detect() == 1
    assert detect() == 0
    with Session(engine) as db:
        rows = db.scalars(select(DetectionAlert).order_by(DetectionAlert.rule_id)).all()
        assert [r.rule_id for r in rows] == ["CNX-001", "CNX-002"]
        ids = list(db.scalars(select(SecurityEvent.id).order_by(SecurityEvent.event_time)))
        assert rows[1].evidence_ids == ids[:6]
        assert rows[1].trigger_id == ids[5]
        assert rows[1].severity == "high"


def test_ingestion_and_alert_api(lab, soc_api, event_factory, headers_for):
    _, detect, headers = lab
    client, _ = soc_api
    events = [event_factory(
        record_id=i+1, event_id=4625 if i < 5 else 4624, computer="test-endpoint-1",
        event_data=DATA, event_time=(START + timedelta(seconds=i)).isoformat()+"Z"
    ) for i in range(6)]
    for expected in [6, 0]:
        r = client.post("/api/v1/events/batch", headers=headers, json={"events": events})
        assert r.status_code == 200
        assert r.json()["accepted"] == expected
        assert detect() == int(expected > 0)
    response = client.get("/api/v1/alerts", headers=headers_for("analyst"))
    assert response.status_code == 200
    alert, = response.json()
    assert alert["rule_id"] == "CNX-002"
    assert len(alert["evidence_ids"]) == 6
