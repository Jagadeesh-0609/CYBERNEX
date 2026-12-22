from datetime import datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.api import analytics
from app.models import Collector, SecurityEvent
from app.models.alert import AlertActivity, DetectionAlert

NOW = datetime(2026, 1, 2, 12, 30)
ROOT = "/api/v1/analytics/"
ROUTES = ["overview", "events", "alerts", "response", "analysts"]


@pytest.fixture
def read(soc_api, headers_for, monkeypatch):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    monkeypatch.setattr(analytics, "clock", lambda: NOW)

    def call(route, role="admin", **params):
        headers = headers_for(role) if role else {}
        return client.get(ROOT + route, params=params, headers=headers)
    return call


@pytest.mark.parametrize("route", ROUTES)
def test_login_required(read, route):
    assert read(route, None).status_code == 401


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
@pytest.mark.parametrize("route", ROUTES)
def test_roles(read, role, route):
    expected = 403 if route == "analysts" and role != "admin" else 200
    assert read(route, role).status_code == expected


@pytest.mark.parametrize("route", ROUTES[1:])
@pytest.mark.parametrize("hours", [0, 721])
def test_bounds(read, route, hours):
    assert read(route, hours=hours).status_code == 422


def test_empty(read):
    assert read("overview").json()["last_received_utc"] is None
    assert read("alerts").json()["total"] == 0
    assert read("analysts").json()["actors"] == []
    r = read("response").json()
    assert r["mtta"] == r["mttr"] == {"seconds": None, "samples": 0}
    assert read("events", interval="minute").status_code == 422


def test_collectors(read, soc_api, asset_factory, collector_factory):
    asset = asset_factory()
    for i, age in enumerate([120, 119, 121, None, 0, -30]):
        reg, _ = collector_factory(asset["id"], f"reader-{i}")
        with Session(soc_api[1]) as db, db.begin():
            c = db.get(Collector, reg["collector"]["id"])
            c.last_seen_at = NOW - timedelta(seconds=age) if age is not None else None
            c.is_active = i != 4
    result = read("overview").json()
    assert result["assets"] == {"registered": 1, "active": 1, "monitored": 1}
    assert result["collectors"] == dict(online=2, revoked=1, stale=1, never_seen=1, clock_skew=1)


@pytest.mark.parametrize("interval,buckets", [("hour", 25), ("day", 2)])
def test_event_times(read, soc_api, collector_factory, interval, buckets):
    reg, _ = collector_factory()
    with Session(soc_api[1]) as db, db.begin():
        for i, age in enumerate([0, 1, 2, 3, 86400, 86401]):
            db.add(SecurityEvent(collector_id=reg["collector"]["id"], event_id=4624+i%2,
                record_id=i+1, fingerprint=f"{i:064x}", level=0, computer="test-endpoint",
                event_time=NOW-timedelta(seconds=age), received_at=NOW,
                channel="System" if i == 2 else "Security",
                provider="other" if i == 3 else analytics.AUDIT,
                event_data={"TargetUserName": "hidden-value"}))
    r = read("events", interval=interval)
    assert "hidden-value" not in r.text
    data = r.json()
    assert data["totals"] == dict(events=4, successful_logons=1, failed_logons=1)
    assert data["by_channel"] == {"Security":3,"System":1}
    assert len(data["timeline"]) == buckets
    assert data["timeline"][0]["events"] == 1
    assert data["timeline"][-1]["events"] == 3
    assert sum(t["count"] for t in data["top_events"]) == 4
    assert read("overview").json()["stored_events"] == 6


@pytest.fixture
def records(soc_api, collector_factory):
    reg, _ = collector_factory()
    with Session(soc_api[1]) as db, db.begin():
        for i, status in enumerate(["open", "resolved", "closed", "investigating"]):
            detected = NOW - timedelta(hours=30 if i == 0 else 1)
            alert = DetectionAlert(rule_id="CNX-003", severity="critical" if not i else "medium",
                asset_id=reg["collector"]["asset_id"], trigger_id=i+1, group_key="a"*64,
                target="private", first_at=detected, triggered_at=detected, detected_at=detected,
                evidence_ids=[i+1], status=status,
                classification={"closed":"false_positive","resolved":"true_positive"}.get(status))
            db.add(alert)
            db.flush()
            activity = [[], [("acknowledge", 10), ("resolve", 60), ("reopen", 90),
                             ("acknowledge", 100), ("resolve", 120)],
                        [("acknowledge", 30), ("false_positive", 90)], []][i]
            for version, (action, delay) in enumerate(activity, 1):
                db.add(AlertActivity(alert_id=alert.id, version=version, actor_id=1,
                       action=action, note="secret note", before_state={}, after_state={},
                       occurred_at=detected+timedelta(seconds=delay)))


def test_queue_includes_old_alerts(read, records):
    q = read("overview").json()
    assert (q["outstanding"], q["critical_outstanding"], q["unassigned_outstanding"]) == (2,1,2)
    r = read("alerts").json()
    assert r["total"] == 3
    assert r["by_rule"] == {"CNX-003": 3}
    assert r["by_classification"] == {"true_positive":1, "false_positive":1}
    assert r["by_status"]["open"] == r["by_severity"]["critical"] == 0
    assert read("alerts", hours=48).json()["total"] == 4


def test_first_response_only(read, records):
    r = read("response").json()
    assert r["mtta"] == {"seconds":20, "samples":2}
    assert r["mttr"] == {"seconds":60, "samples":1}
    assert r["detected"] == 3


def test_activity_counts(read, records):
    r = read("analysts")
    assert "secret note" not in r.text
    actor, = r.json()["actors"]
    assert actor["total"] == 7
    assert actor["actions"]["acknowledge"] == 3
