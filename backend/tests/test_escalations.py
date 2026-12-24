"""Current-cycle escalation deadlines, lifecycle and access boundaries."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session

from app.api import escalations
from app.models.alert import AlertActivity, DetectionAlert

NOW = datetime(2026, 12, 24, 6, 0)
URL = "/api/v1/escalations"


@pytest.fixture
def seeded(soc_api, headers_for, monkeypatch):
    client, engine = soc_api
    monkeypatch.setattr(escalations, "utc_now", lambda: NOW)
    def add(minutes, severity="medium", status="open", **fields):
        stamp = NOW - timedelta(minutes=minutes)
        with Session(engine) as db, db.begin():
            trigger = (db.scalar(select(DetectionAlert.id).order_by(DetectionAlert.id.desc()).limit(1)) or 0) + 1
            alert = DetectionAlert(**(dict(rule_id="CNX-003", severity=severity, status=status,
                asset_id=1, trigger_id=trigger, group_key="a"*64, target="private-target",
                source_ip="192.0.2.1", first_at=stamp, triggered_at=stamp, detected_at=stamp,
                evidence_ids=[trigger]) | fields))
            db.add(alert)
            db.flush()
            return alert.id
    def history(alert_id, version, minutes, action="reopen"):
        with Session(engine) as db, db.begin():
            db.add(AlertActivity(alert_id=alert_id, version=version, actor_id=1,
                action=action, before_state={}, after_state={}, occurred_at=NOW-timedelta(minutes=minutes)))
    return client, engine, headers_for, add, history


@pytest.mark.parametrize("severity,ack,resolve", [
    ("critical",15,240), ("high",30,480), ("medium",120,1440), ("low",240,4320)])
def test_exact_deadlines_and_warning_boundaries(seeded, severity, ack, resolve):
    client, _, headers, add, _ = seeded
    cases = [(ack-5-1/60,"on_track","on_track","on_track"),
             (ack-5,"due_soon","on_track","due_soon"),
             (ack-1/60,"due_soon","on_track","due_soon"),
             (ack,"overdue","on_track","overdue"),
             (resolve-60-1/60,"overdue","on_track","overdue"),
             (resolve-60,"overdue","due_soon","overdue"),
             (resolve-1/60,"overdue","due_soon","overdue"),
             (resolve,"overdue","overdue","overdue")]
    ids = [add(minutes,severity) for minutes,*_ in cases]
    response=client.get(URL,headers=headers())
    assert response.status_code==200, response.text
    data = response.json()
    rows = {x["alert_id"]:x for x in data["items"]}
    for identifier,(minutes,a,r,state) in zip(ids,cases):
        row=rows[identifier]
        assert (row["acknowledgement_state"],row["resolution_state"],row["state"])==(a,r,state)
        started=NOW-timedelta(minutes=minutes)
        assert datetime.fromisoformat(row["cycle_start"])==started.replace(tzinfo=timezone.utc)
        assert datetime.fromisoformat(row["acknowledgement_due"])==(started+timedelta(minutes=ack)).replace(tzinfo=timezone.utc)
        assert datetime.fromisoformat(row["resolution_due"])==(started+timedelta(minutes=resolve)).replace(tzinfo=timezone.utc)
    assert data["summary"]=={"total":8,"by_state":{"overdue":5,"due_soon":2,"on_track":1,"unavailable":0},
                             "acknowledgement_overdue":5,"resolution_overdue":1}


def test_acknowledged_active_and_terminal(seeded):
    client, _, headers, add, _ = seeded
    a = add(130,status="acknowledged")
    b = add(1380,status="investigating")
    c = add(1440,status="investigating")
    add(2000,status="resolved")
    add(2000,status="closed")
    data = client.get(URL,headers=headers()).json()
    assert [x["alert_id"] for x in data["items"]]==[c,b,a]
    assert all(x["acknowledgement_state"]=="acknowledged" for x in data["items"])
    assert [x["resolution_state"] for x in data["items"]]==["overdue","due_soon","on_track"]
    assert data["summary"]["acknowledgement_overdue"]==0
    assert data["summary"]["resolution_overdue"]==1
    assert data["summary"]["total"]==3


def test_reopen_uses_latest_version_and_other_actions_do_not_reset(seeded):
    client, _, headers, add, history = seeded
    a=add(3000,version=6)
    history(a,1,5)  # a clock anomaly: newest timestamp, but not latest version
    history(a,4,130)
    history(a,5,3,"note")
    history(a,6,2,"assign")
    history(a,7,1)  # ignore an activity newer than the alert's current version
    data=client.get(URL,headers=headers()).json()["items"][0]
    assert datetime.fromisoformat(data["cycle_start"])==(NOW-timedelta(minutes=130)).replace(tzinfo=timezone.utc)
    assert data["acknowledgement_state"]=="overdue"
    assert data["resolution_state"]=="on_track"


def test_reopened_active_cycle(seeded):
    client, _, headers, add, history = seeded
    a=add(3000,version=4)
    history(a,4,1)
    row=client.get(URL,headers=headers()).json()["items"][0]
    assert row["state"]=="on_track"
    assert row["acknowledgement_state"]=="on_track"


def test_unavailable_clock_and_severity(seeded):
    client, _, headers, add, history = seeded
    ids=[add(-1),add(200,"unexpected"),add(10,version=2),add(10,version=2)]
    history(ids[2],2,20)
    history(ids[3],2,-1)
    data=client.get(URL,headers=headers()).json()
    assert data["summary"]["by_state"]["unavailable"]==4
    assert {x["alert_id"] for x in data["items"]}==set(ids)
    assert all(x["acknowledgement_due"] is None and x["resolution_due"] is None
               and x["acknowledgement_state"]=="unavailable" and x["resolution_state"]=="unavailable" for x in data["items"])


def test_priority_filters_pagination_and_stable_ties(seeded):
    client, _, headers, add, _ = seeded
    healthy=add(1,"critical")
    unavailable=add(-1)
    medium=add(121)
    warning=add(26,"high")
    critical=add(16,"critical")
    tied=add(16,"critical")
    h=headers()
    data=client.get(URL,headers=h).json()
    assert [x["alert_id"] for x in data["items"]]==[critical,tied,medium,warning,unavailable,healthy]
    overlap=client.get(URL+"?state=overdue&severity=critical&limit=1",headers=h).json()
    assert overlap["has_more"] and overlap["items"][0]["alert_id"]==critical
    assert overlap["summary"]==data["summary"]
    next_page=client.get(URL+"?state=overdue&severity=critical&limit=1&offset=1",headers=h).json()
    assert not next_page["has_more"] and next_page["items"][0]["alert_id"]==tied
    assert client.get(URL+"?state=on_track&severity=low",headers=h).json()["items"]==[]


@pytest.mark.parametrize("role",["admin","analyst","viewer"])
def test_authorization_and_read_only(seeded,role):
    client, engine, headers, add, _=seeded
    a=add(200)
    response=client.get(URL,headers=headers(role))
    assert response.status_code==200 and response.headers["cache-control"]=="no-store"
    assert response.json()["items"][0]["alert_id"]==a
    assert "private-target" not in response.text and "192.0.2.1" not in response.text
    assert response.json()["policy_version"]=="cnx-local-sla-v1"
    with Session(engine) as db:
        alert=db.get(DetectionAlert,a)
        assert alert.status=="open" and alert.version==0 and alert.assignee_id is None and alert.classification is None
        assert list(db.scalars(select(AlertActivity)))==[]
    assert client.post(URL,headers=headers(role),json={}).status_code==405


def test_invalid_requests_and_empty_queue(seeded):
    client,_,headers,_,_=seeded
    assert client.get(URL).status_code==401
    h=headers()
    for query in ("limit=0","limit=101","offset=-1","offset=100001","state=done","severity=unknown"):
        assert client.get(URL+"?"+query,headers=h).status_code==422
    data=client.get(URL,headers=h).json()
    assert data["summary"]=={"total":0,"by_state":{"overdue":0,"due_soon":0,"on_track":0,"unavailable":0},
                             "acknowledgement_overdue":0,"resolution_overdue":0}
    assert data["items"]==[] and not data["has_more"]


def test_mysql_compilation_and_severity_recalculation(seeded):
    sql=str(select(escalations.escalation_rows(NOW)).compile(dialect=mysql.dialect()))
    assert "alert_activity" in sql and "sla_rows" in sql and "CASE WHEN" in sql
    client,engine,headers,add,history=seeded
    a=add(20,"low")
    assert client.get(URL,headers=headers()).json()["items"][0]["state"]=="on_track"
    with Session(engine) as db,db.begin():
        alert=db.get(DetectionAlert,a)
        alert.severity="critical"
        alert.version=1
    history(a,1,1,"severity")
    row=client.get(URL,headers=headers()).json()["items"][0]
    assert row["state"]=="overdue"
    assert datetime.fromisoformat(row["cycle_start"])==(NOW-timedelta(minutes=20)).replace(tzinfo=timezone.utc)


def test_actual_lifecycle_transitions_recompute_queue(seeded, monkeypatch):
    client,engine,headers,add,_=seeded
    monkeypatch.setattr(escalations,"utc_now",lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    # Backdate the isolated fixture relative to the real clock used by actions.
    stamp=datetime.now(timezone.utc).replace(tzinfo=None)-timedelta(days=3)
    a=add(4320,detected_at=stamp,first_at=stamp,triggered_at=stamp)
    h=headers("analyst")
    def state():
        return client.get(URL,headers=h).json()["items"]
    def act(action,version,**fields):
        response=client.post(f"/api/v1/alerts/{a}/actions",headers=h,
                             json=dict(action=action,version=version,**fields))
        assert response.status_code==200,response.text
    assert state()[0]["acknowledgement_state"]=="overdue"
    act("acknowledge",0)
    assert state()[0]["acknowledgement_state"]=="acknowledged"
    assert state()[0]["resolution_state"]=="overdue"
    act("investigate",1)
    act("resolve",2,note="Isolated verification")
    assert state()==[]
    act("reopen",3,note="Isolated verification")
    assert state()[0]["state"]=="on_track"
    with Session(engine) as db:
        reopen=db.scalar(select(AlertActivity).where(AlertActivity.alert_id==a,AlertActivity.action=="reopen"))
        assert datetime.fromisoformat(state()[0]["cycle_start"])==reopen.occurred_at.replace(tzinfo=timezone.utc)
