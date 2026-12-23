"""Local fixtures only. No logons or network traffic."""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.alert_origin import origin
from app.detection import scan, PROVIDER
from app.cnx002 import scan_success
from app.windows_rules import scan_windows
from app.models import SecurityEvent
from app.models.alert import DetectionAlert


@pytest.mark.parametrize("value", ["-", "", None, "bad", "0.0.0.0", "::", "224.0.0.1"])
def test_missing_source(value):
    assert origin(value)["ip"] is None


def test_conflict_and_local():
    e = SimpleNamespace(event_data={"IpAddress": "192.0.2.1"}, computer="host", id=7, event_id=4625)
    assert origin("192.0.2.2", e)["basis"] == "conflict"
    assert origin("192.0.2.2", e)["ip"] is None
    assert origin("::ffff:192.0.2.1", e)["ip"] == "192.0.2.1"
    assert origin("::1")["ip"] == "::1"


def test_detector_to_queue_and_detail(soc_api, collector_factory, headers_for):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    c = collector_factory()[0]["collector"]
    other = collector_factory()[0]["collector"]
    start = datetime(2026, 1, 1)
    now = start + timedelta(minutes=3)
    with Session(engine) as db, db.begin():
        for i, code in enumerate([4625]*5 + [4624, 4740, 4720], 1):
            data = dict(TargetUserName="lab", LogonType="3", IpAddress="::ffff:192.0.2.18")
            if code == 4740:
                data = dict(CallerComputerName="LAB-PC", TargetUserName="lab")
            db.add(SecurityEvent(collector_id=c["id"], event_id=code, record_id=i,
                                 event_time=start + timedelta(seconds=i), received_at=now,
                                 computer="destination", channel="Security", level=0,
                                 provider=PROVIDER, fingerprint=f"{i:064x}", event_data=data))
        db.flush()
        assert scan(db, now=now)["created"] == 1
        db.flush()
        assert scan_success(db, now=now)["created"] == 1
        db.flush()
        scan_windows(db, now=now)
    path = "/api/v1/alerts"
    headers = headers_for("analyst")
    items = {a["rule_id"]: a for a in client.get(path, headers=headers).json()}
    for rule in ["CNX-001", "CNX-002", "CNX-003"]:
        a = items[rule]
        assert a["origin"]["ip"] == "192.0.2.18"
        assert a["origin"]["endpoint"] == "destination"
        assert a["origin"]["basis"] == ("trigger" if rule == "CNX-003" else "rule")
        assert client.get(f"{path}/{a['id']}", headers=headers).json()["origin"] == a["origin"]
    assert items["CNX-005"]["origin"]["ip"] is None
    assert items["CNX-005"]["origin"]["workstation"] == "LAB-PC"
    if other["asset_id"] != c["asset_id"]:
        with Session(engine) as db, db.begin():
            a = db.scalar(select(DetectionAlert).where(DetectionAlert.rule_id == "CNX-003"))
            a.asset_id = other["asset_id"]
        info = client.get(f"{path}/{items['CNX-003']['id']}", headers=headers).json()["origin"]
        assert info["ip"] is None and info["endpoint"] is None
