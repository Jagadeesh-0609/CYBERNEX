from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import PROVIDER, scan
from app.models import SecurityEvent
from app.models.alert import DetectionAlert

BASE = datetime(2026, 1, 1)


def run_scan(engine):
    with Session(engine) as db, db.begin():
        return scan(db, now=BASE + timedelta(hours=1))


def seed(engine, cid, offsets, **changes):
    with Session(engine) as db, db.begin():
        for i, offset in enumerate(offsets):
            fields = dict(
                collector_id=cid, fingerprint=f"{i:064x}", event_id=4625,
                record_id=i+1, channel="Security", provider=PROVIDER,
                computer="test-endpoint", level=0,
                event_time=BASE+timedelta(seconds=offset), received_at=BASE,
                event_data={"TargetUserName": "tester", "IpAddress": "192.0.2.1"},
            )
            if i == len(offsets)-1:
                fields.update(changes)
            db.add(SecurityEvent(**fields))


@pytest.mark.parametrize("end,expected", [(300, 1), (301, 0)])
def test_window(soc_api, collector_factory, end, expected):
    _, engine = soc_api
    registration, _ = collector_factory()
    seed(engine, registration["collector"]["id"], [0, 1, 2, 3, end])
    assert run_scan(engine)["created"] == expected


@pytest.mark.parametrize("changes", [
    {"event_id": 4624}, {"channel": "System"}, {"provider": "Other"},
    {"event_data": {}}, {"event_data": {"TargetUserName": "-"}},
    {"event_data": {"TargetUserName": "tester", "IpAddress": "192.0.2.2"}},
    {"event_data": {"TargetUserName": "other", "IpAddress": "192.0.2.1"}},
    {"event_data": {"TargetUserName": "tester", "TargetDomainName": "OTHER",
                    "IpAddress": "192.0.2.1"}},
])
def test_no_false_merge(soc_api, collector_factory, changes):
    _, engine = soc_api
    registration, _ = collector_factory()
    seed(engine, registration["collector"]["id"], range(5), **changes)
    assert run_scan(engine)["created"] == 0


def test_replay_and_cooldown(soc_api, collector_factory):
    _, engine = soc_api
    registration, _ = collector_factory()
    seed(engine, registration["collector"]["id"], [0,1,2,3,4,5,400,401,402,403,404])
    assert run_scan(engine)["created"] == 2
    assert run_scan(engine)["created"] == 0
    with Session(engine) as db:
        rows = db.scalars(select(DetectionAlert)).all()
        assert len(rows) == 2
        assert all(len(set(a.evidence_ids)) == 5 for a in rows)


def test_separate_assets(soc_api, collector_factory):
    _, engine = soc_api
    for name in ("one", "two"):
        reg, _ = collector_factory(name=name)
        seed(engine, reg["collector"]["id"], range(3))
    assert run_scan(engine)["created"] == 0


def test_same_asset_replay(soc_api, collector_factory, asset_factory):
    _, engine = soc_api
    asset = asset_factory()
    for name in ("one", "two"):
        reg, _ = collector_factory(asset["id"], name)
        seed(engine, reg["collector"]["id"], range(3))
    assert run_scan(engine)["created"] == 0


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_read_alerts(soc_api, collector_factory, headers_for, role):
    client, engine = soc_api
    reg, _ = collector_factory()
    seed(engine, reg["collector"]["id"], range(5))
    assert run_scan(engine)["created"] == 1
    response = client.get("/api/v1/alerts", headers=headers_for(role))
    assert response.status_code == 200
    item, = response.json()
    assert item["rule_id"] == "CNX-001"
    assert len(item["evidence_ids"]) == 5
    assert "group_key" not in item


def test_alert_auth(soc_api):
    client, _ = soc_api
    assert client.get("/api/v1/alerts").status_code == 401
