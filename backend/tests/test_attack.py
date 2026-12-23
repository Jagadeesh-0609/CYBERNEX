from datetime import datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.api import analytics
from app.attack import ATTACK_VERSION, RULES, coverage, rule_context
from app.models import SecurityEvent
from app.models.alert import DetectionAlert
from app.windows_rules import scan_windows

NOW = datetime(2026, 12, 23, 12, 0)


def test_catalogue():
    assert ATTACK_VERSION == "20.1"
    assert set(RULES) == {f"CNX-{i:03}" for i in range(1, 9)}
    expected = [["T1110.001"], ["T1110.001", "T1078"], ["T1136"], ["T1531"],
                ["T1531"], ["T1685.005"], [], []]
    for i, ids in enumerate(expected, 1):
        assert [t["id"] for t in rule_context(f"CNX-{i:03}")["techniques"]] == ids
    assert rule_context("CNX-005")["status"] == "context_only"
    assert rule_context("CNX-006")["techniques"][0]["tactic"] == "Defense Impairment"
    assert rule_context("CNX-002")["techniques"][1]["association"] == "context_only"
    assert rule_context("other")["status"] == "unmapped"
    a = rule_context("CNX-003")
    a["techniques"][0]["name"] = "changed"
    assert rule_context("CNX-003")["techniques"][0]["name"] == "Create Account"


def test_coverage_aggregation():
    r = coverage({"CNX-002": 2, "CNX-003": 1, "CNX-005": 3, "CNX-007": 4,
                  "CNX-008": 5, "unknown": 1})
    assert r["summary"] == dict(candidate=3, context_only=3, unmapped=10, total=16,
                                known_rules=8, candidate_rules=5, context_only_rules=1,
                                unmapped_rules=2, distinct_techniques=5)
    tactics = {t["id"]: t for t in r["tactics"]}
    assert len(tactics) == 15
    assert tactics["TA0001"]["alert_count"] == 2
    assert tactics["TA0006"]["alert_count"] == 2
    assert tactics["TA0040"]["alert_count"] == 3
    assert tactics["TA0112"]["candidate_rules"] == ["CNX-006"]
    assert sum(t["alert_count"] for t in tactics.values()) != r["summary"]["total"]
    assert coverage({})["summary"]["total"] == 0


@pytest.mark.parametrize("role,expected", [(None,401),("viewer",200),("analyst",200),("admin",200)])
def test_coverage_access(soc_api, headers_for, role, expected):
    r = soc_api[0].get("/api/v1/analytics/attack", headers=headers_for(role) if role else {})
    assert r.status_code == expected
    if role:
        assert r.json()["summary"]["total"] == 0


def add_alert(db, rule, asset, trigger, at, evidence=None):
    alert = DetectionAlert(rule_id=rule, severity="medium", asset_id=asset, trigger_id=trigger,
                           group_key="a"*64, target="private-target", first_at=at, triggered_at=at,
                           detected_at=at, evidence_ids=[trigger] if evidence is None else evidence,
                           status="closed", classification="false_positive")
    db.add(alert)
    db.flush()
    return alert.id


def test_time_bounds(soc_api, headers_for, collector_factory, monkeypatch):
    monkeypatch.setattr(analytics, "clock", lambda: NOW)
    reg, _ = collector_factory()
    asset = reg["collector"]["asset_id"]
    with Session(soc_api[1]) as db, db.begin():
        for i, (rule, age) in enumerate([("CNX-002", 1), ("CNX-005", 24), ("CNX-008", 2),
                                         ("CNX-003", 25), ("CNX-004", 0), ("CNX-006", -1)]):
            add_alert(db, rule, asset, i+1, NOW-timedelta(hours=age))
    path = "/api/v1/analytics/attack"
    headers = headers_for("viewer")
    r = soc_api[0].get(path, headers=headers)
    assert r.status_code == 200
    assert "private-target" not in r.text
    s = r.json()["summary"]
    assert [s[k] for k in ("total","candidate","context_only","unmapped")] == [3,1,1,1]
    assert soc_api[0].get(path, headers=headers, params={"hours":48}).json()["summary"]["total"] == 4
    for hours in (0, 721):
        assert soc_api[0].get(path, headers=headers, params={"hours":hours}).status_code == 422


def test_trigger_and_classification(soc_api, headers_for, collector_factory):
    first, _ = collector_factory()
    second, _ = collector_factory()
    collector = first["collector"]["id"]
    asset = first["collector"]["asset_id"]
    other = second["collector"]["asset_id"]
    with Session(soc_api[1]) as db, db.begin():
        e = SecurityEvent(collector_id=collector, event_id=4720, record_id=1,
            fingerprint="c"*64, level=0, computer="test", event_time=NOW-timedelta(seconds=1),
            received_at=NOW, channel="Security", provider="Microsoft-Windows-Security-Auditing",
            event_data={"TargetUserName":"authorized", "secret":"raw-payload"})
        db.add(e)
        db.flush()
        scan_windows(db, now=NOW)
        from sqlalchemy import select
        created = db.scalar(select(DetectionAlert).where(DetectionAlert.rule_id == "CNX-003"))
        created.classification = "true_positive"
        created.status = "resolved"
        good = created.id
        wrong_asset = add_alert(db, "CNX-004", other, e.id, NOW)
        absent = add_alert(db, "CNX-005", asset, 9999, NOW)
        not_linked = add_alert(db, "CNX-006", asset, e.id, NOW, [])
        wrong_type = add_alert(db, "CNX-001", asset, e.id, NOW)
        ids = add_alert(db, "CNX-007", asset, e.id, NOW)
        ioc = add_alert(db, "CNX-008", asset, e.id, NOW)
    client = soc_api[0]
    headers = headers_for("viewer")

    def detail(id):
        r = client.get(f"/api/v1/alerts/{id}", headers=headers)
        assert r.status_code == 200
        assert "raw-payload" not in r.text
        return r.json()

    a = detail(good)
    assert a["classification"] == "true_positive"
    assert a["attack"]["status"] == "candidate"
    assert a["attack"]["trigger_status"] == "consistent"
    assert a["attack"]["techniques"][0]["id"] == "T1136"
    for id in (wrong_asset, absent, not_linked, wrong_type):
        a = detail(id)
        assert a["classification"] == "false_positive"
        assert a["attack"]["trigger_status"] == "missing_or_mismatched"
    for id in (ids, ioc):
        assert detail(id)["attack"]["status"] == "unmapped"
        assert detail(id)["attack"]["trigger_status"] == "not_applicable"
    assert client.get(f"/api/v1/alerts/{good}").status_code == 401
