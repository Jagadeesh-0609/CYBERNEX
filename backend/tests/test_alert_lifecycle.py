from datetime import datetime

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User, SecurityEvent
from app.models.alert import DetectionAlert, AlertActivity


@pytest.fixture
def case(soc_api, headers_for, collector_factory):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    reg, _ = collector_factory()
    c = reg["collector"]
    now = datetime(2026, 1, 1)
    with Session(engine) as db, db.begin():
        event = SecurityEvent(collector_id=c["id"], event_id=4720, record_id=5,
                              channel="Security", provider="Microsoft-Windows-Security-Auditing",
                              fingerprint="a"*64, computer="test-endpoint", level=0,
                              event_time=now, received_at=now, event_data={"TargetUserName": "lab"})
        db.add(event)
        db.flush()
        a = DetectionAlert(rule_id="CNX-003", severity="medium", asset_id=c["asset_id"],
                           trigger_id=event.id, target="lab", source_ip=None, group_key="b"*64,
                           first_at=now, triggered_at=now, detected_at=now, evidence_ids=[event.id])
        db.add(a)
        db.flush()
        path = f"/api/v1/alerts/{a.id}"
        ids = {email.split("@")[0]: i for i, email in db.execute(select(User.id, User.email))}

    def post(action, version, role="analyst", **extra):
        return client.post(path + "/actions", headers=headers_for(role),
                           json=dict(action=action, version=version, **extra))

    def get(suffix="", role="analyst"):
        return client.get(path + suffix, headers=headers_for(role))

    return post, get, ids


@pytest.mark.parametrize("action,status,classification", [
    ("resolve", "resolved", "true_positive"), ("false_positive", "closed", "false_positive")
])
def test_lifecycle(case, action, status, classification):
    post, get, ids = case
    assert get().json()["version"] == 0
    assert post("acknowledge", 0).json()["assignee_id"] == ids["analyst"]
    assert post("investigate", 1).json()["status"] == "investigating"
    assert post("note", 2, note="Reviewed evidence").status_code == 200
    assert post("severity", 3, severity="high", note="Review scope").json()["severity"] == "high"
    r = post(action, 4, note="Documented decision")
    assert r.json()["classification"] == classification
    assert r.json()["status"] == status
    assert post("note", 5, note="late").status_code == 409
    r = post("reopen", 5, note="New evidence")
    assert r.json()["status"] == "open" and r.json()["classification"] is None
    assert r.json()["assignee_id"] is None
    history = get("/history").json()
    assert [h["version"] for h in history] == list(range(1, 7))
    assert all(h["actor_id"] == ids["analyst"] for h in history)
    assert history[2]["note"] == "Reviewed evidence"
    assert history[3]["before"]["severity"] == "medium"
    assert history[3]["after"]["severity"] == "high"
    assert get("/history?limit=1&offset=2").json() == history[2:3]


@pytest.mark.parametrize("suffix", ["", "/history", "/evidence"])
def test_read_permissions(case, suffix):
    _, get, _ = case
    assert get(suffix, role="viewer").status_code == 200
    assert get(suffix, role="admin").status_code == 200


def test_evidence(case):
    _, get, _ = case
    payload = get("/evidence").json()
    assert payload["missing_ids"] == []
    assert payload["events"][0]["event_id"] == 4720
    assert "fingerprint" not in payload["events"][0]


def test_viewer_forbidden(case):
    post, get, _ = case
    assert post("acknowledge", 0, "viewer").status_code == 403
    assert get("/history").json() == []


def test_assignee_policy(case, soc_api, headers_for):
    post, _, ids = case
    url = "/api/v1/alerts/assignees"
    assert soc_api[0].get(url, headers=headers_for("viewer")).status_code == 403
    users = soc_api[0].get(url, headers=headers_for("admin")).json()
    assert {u["id"] for u in users} == {ids["admin"], ids["analyst"]}
    assert post("assign", 0, "admin", assignee_id=ids["viewer"]).status_code == 422
    assert post("assign", 0, assignee_id=ids["admin"]).status_code == 403
    assert post("assign", 0, "admin", assignee_id=ids["admin"]).status_code == 200
    assert post("acknowledge", 1).status_code == 403
    assert post("assign", 1, "admin", assignee_id=ids["analyst"]).status_code == 200
    assert post("unassign", 2).status_code == 200
    assert post("assign", 3, assignee_id=ids["analyst"]).status_code == 200


def test_stale_version(case):
    post, get, _ = case
    assert post("acknowledge", 0).status_code == 200
    assert post("investigate", 0).status_code == 409
    assert get().json()["status"] == "acknowledged"
    assert len(get("/history").json()) == 1


@pytest.mark.parametrize("action", ["resolve", "false_positive", "investigate", "reopen", "unassign"])
def test_transition_guard(case, action):
    post, get, _ = case
    assert post(action, 0, note="review").status_code == 409
    assert get().json()["version"] == 0


@pytest.mark.parametrize("action,extra", [
    ("note", {"note":"  "}), ("severity", {"severity":"high"}), ("resolve", {}),
    ("false_positive", {}), ("reopen", {}), ("assign", {}), ("unsupported", {}),
    ("acknowledge", {"actor_id":99}), ("note", {"note":"x"*2001}),
])
def test_input_guard(case, action, extra):
    post, get, _ = case
    assert post(action, 0, **extra).status_code == 422
    assert get("/history").json() == []


def test_missing_alert_and_auth(soc_api, headers_for):
    client, _ = soc_api
    path = "/api/v1/alerts/999999"
    assert client.get(path).status_code == 401
    assert client.get(path, headers=headers_for("admin")).status_code == 404
    assert client.post(path+"/actions", json={"action":"acknowledge","version":0}).status_code == 401


def test_queue_filters(case, soc_api, headers_for):
    post, _, ids = case
    assert post("acknowledge", 0).status_code == 200
    client, _ = soc_api
    headers = headers_for("viewer")
    path = "/api/v1/alerts"
    assert client.get(path, params={"status":"open"}, headers=headers).json() == []
    params = {"assignee_id":ids["analyst"], "severity":"medium", "rule_id":"CNX-003"}
    assert len(client.get(path, params=params, headers=headers).json()) == 1


def test_rollback_on_history_failure(case, monkeypatch):
    post, get, _ = case
    from sqlalchemy.exc import SQLAlchemyError
    original = Session.commit

    def fail_history(session):
        if any(isinstance(x, AlertActivity) for x in session.new):
            raise SQLAlchemyError("simulated failure")
        return original(session)

    monkeypatch.setattr(Session, "commit", fail_history)
    assert post("acknowledge", 0).status_code == 503
    assert get().json()["version"] == 0
    assert get("/history").json() == []
