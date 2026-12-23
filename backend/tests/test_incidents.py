"""Isolated case integration, authorization, concurrency and migration checks."""
from datetime import datetime
from pathlib import Path
import importlib.util
import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.models import Base, DetectionAlert, Incident, User, SecurityEvent, IncidentActivity, IncidentAlert

@pytest.fixture
def setup_case(soc_api, headers_for, collector_factory):
    client,engine=soc_api
    assert engine.dialect.name=="sqlite"
    c=collector_factory()[0]["collector"]
    now=datetime(2026,1,1)
    with Session(engine) as db,db.begin():
        ids=[]
        for i in range(1,5):
            e=SecurityEvent(collector_id=c["id"],event_id=4625,record_id=i,channel="Security",
                provider="Microsoft-Windows-Security-Auditing",fingerprint=f"{i:064x}",computer="test-endpoint",
                level=0,event_time=now,received_at=now,event_data={"IpAddress":"192.168.0.5"})
            db.add(e);db.flush()
            a=DetectionAlert(rule_id="CNX-001",severity="medium",asset_id=c["asset_id"],trigger_id=e.id,
                target="test-user",source_ip="192.168.0.5",group_key=f"{i:064x}",first_at=now,
                triggered_at=now,detected_at=now,evidence_ids=[e.id])
            db.add(a);db.flush();ids.append(a.id)
        users={email.split("@")[0]:id for id,email in db.execute(select(User.id,User.email))}
    return client,engine,headers_for,ids,users

def create(c,h,ids,role="analyst",**extra):
    return c.post("/api/v1/incidents",headers=h(role),json=dict(title="Investigate suspicious events",
        description="Test case grouping",severity="high",alert_ids=ids)|extra)

def action(c,h,case,version,act,role="analyst",**extra):
    return c.post(f"/api/v1/incidents/{case}/actions",headers=h(role),
        json=dict(version=version,action=act,note="Authorized test investigation")|extra)

def test_case_evidence_preserved(setup_case):
    c,engine,h,ids,users=setup_case
    r=create(c,h,ids[:2]);assert r.status_code==201,r.text
    x=r.json();case=x["id"]
    assert x["owner_id"]==users["analyst"] and x["alert_count"]==2
    detail=c.get(f"/api/v1/incidents/{case}",headers=h("viewer")).json()
    assert [a["id"] for a in detail["alerts"]]==ids[:2]
    assert detail["alerts"][0]["origin"]["ip"]=="192.168.0.5"
    assert all(a["status"]=="open" and a["version"]==0 for a in detail["alerts"])
    evidence=c.get(f"/api/v1/alerts/{ids[0]}/evidence",headers=h("viewer"))
    assert evidence.status_code==200 and len(evidence.json()["events"])==1

def test_lifecycle_and_audit(setup_case):
    c,engine,h,ids,users=setup_case
    k=create(c,h,ids[:1]).json()["id"]
    assert action(c,h,k,0,"status",status="resolved").status_code==409
    for version,status in enumerate(["investigating","resolved","closed","investigating"]):
        r=action(c,h,k,version,"status",status=status);assert r.status_code==200,r.text
    assert action(c,h,k,4,"note").status_code==200
    assert action(c,h,k,5,"severity",severity="critical").status_code==200
    hist=c.get(f"/api/v1/incidents/{k}/history",headers=h("viewer")).json()
    assert [x["version"] for x in hist]==list(range(6,-1,-1))
    assert hist[-1]["action"]=="create" and hist[-1]["before"] is None
    assert hist[0]["after"]["severity"]=="critical"
    assert c.get("/api/v1/incidents?severity=critical&status=investigating",headers=h("viewer")).json()[0]["id"]==k

def test_link_conflicts_and_stale_version(setup_case):
    c,engine,h,ids,_=setup_case
    k=create(c,h,ids[:1]).json()["id"]
    assert create(c,h,ids[:1]).status_code==409
    assert action(c,h,k,0,"link",alert_ids=ids[1:3]).status_code==200
    assert action(c,h,k,0,"note").status_code==409
    assert action(c,h,k,1,"link",alert_ids=ids[1:2]).status_code==409
    assert c.get(f"/api/v1/incidents/{k}",headers=h("admin")).json()["alert_count"]==3
    with Session(engine) as db:
        assert len(list(db.scalars(select(IncidentActivity))))==2
        assert len(list(db.scalars(select(IncidentAlert))))==3

def test_owner_and_viewer_permissions(setup_case):
    c,_,h,ids,u=setup_case
    assert create(c,h,ids[:1],"viewer").status_code==403
    k=create(c,h,ids[:1]).json()["id"]
    assert c.get("/api/v1/incidents",headers=h("viewer")).status_code==200
    assert action(c,h,k,0,"note","viewer").status_code==403
    assert action(c,h,k,0,"assign",owner_id=u["admin"]).status_code==403
    assert action(c,h,k,0,"assign","admin",owner_id=u["viewer"]).status_code==422
    assert action(c,h,k,0,"assign","admin",owner_id=u["admin"]).status_code==200
    assert action(c,h,k,1,"note").status_code==403
    assert action(c,h,k,1,"note","admin").status_code==200

@pytest.mark.parametrize("ids",["duplicate","missing","empty"])
def test_invalid_links(setup_case,ids):
    c,engine,h,real,_=setup_case
    bad={"duplicate":[real[0],real[0]],"missing":[999999],"empty":[]}[ids]
    assert create(c,h,bad).status_code==422
    with Session(engine) as db: assert list(db.scalars(select(Incident)))==[]

def test_closed_case_link_requires_reopen(setup_case):
    c,_,h,ids,_=setup_case
    k=create(c,h,ids[:1]).json()["id"]
    for v,s in enumerate(["investigating","resolved","closed"]):
        assert action(c,h,k,v,"status",status=s).status_code==200
    assert action(c,h,k,3,"link",alert_ids=ids[1:2]).status_code==409
    assert action(c,h,k,3,"status",status="investigating").status_code==200
    assert action(c,h,k,4,"link",alert_ids=ids[1:2]).status_code==200

def test_input_and_auth_validation(setup_case):
    c,_,h,ids,_=setup_case
    assert c.get("/api/v1/incidents").status_code==401
    assert create(c,h,ids[:1],title=" ").status_code==422
    k=create(c,h,ids[:1]).json()["id"]
    assert action(c,h,k,0,"note",status="closed").status_code==422
    assert c.post(f"/api/v1/incidents/{k}/actions",headers=h("analyst"),json={"version":0,"action":"note","note":" "}).status_code==422
    assert c.get("/api/v1/incidents/999999",headers=h("viewer")).status_code==404

def test_incident_migration(tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"migration.db"))
    tables=[t for t in Base.metadata.sorted_tables if t.name not in {"incidents","incident_alerts","incident_activity"}]
    Base.metadata.create_all(engine,tables=tables)
    with engine.begin() as conn:
        conn.exec_driver_sql("INSERT INTO roles (id,name,description) VALUES (1,'admin','existing')")
        conn.exec_driver_sql("INSERT INTO users (id,full_name,email,password_hash,role_id,is_active,version,created_at,updated_at) VALUES (1,'Existing','existing@example.com','test-hash',1,1,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
        p=Path(__file__).resolve().parents[1]/"migrations/versions/0007_incidents.py"
        spec=importlib.util.spec_from_file_location("incident_migration",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        with Operations.context(MigrationContext.configure(conn)): m.upgrade()
        assert {"incidents","incident_alerts","incident_activity"}<=set(inspect(conn).get_table_names())
        assert conn.exec_driver_sql("SELECT email FROM users WHERE id=1").scalar()=="existing@example.com"
    engine.dispose()
