"""Isolated threat-intelligence validation; no live IPs, network or MySQL."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import importlib.util

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.models import Base, ThreatIndicator, ThreatMatch
from app.threat_intelligence import normalize, scan_threats

PATH = "/api/v1/threat-intelligence"

def indicator(**kw):
    return dict(kind="ip",value="192.0.2.45",source="Authorized isolated test",confidence="medium",note="Fixture, not malicious") | kw

def add(c,h,*items):
    return c.post(PATH+"/import",headers=h("admin"),json={"indicators":list(items)})

def run(engine, now):
    with Session(engine) as db,db.begin():
        return scan_threats(db,now)


@pytest.mark.parametrize("kind,value,expected",[
    ("ip","::ffff:192.0.2.45","192.0.2.45"),("ip","2001:0DB8::1","2001:db8::1"),
    ("ip","::",None),("ip","127.0.0.1",None),("ip","192.0.2.0/24",None),("ip","224.0.0.1",None),
    ("domain","ExAmPle.INVALID.","example.invalid"),("domain","*.example.invalid",None),
    ("domain","https://example.invalid",None),("domain","test..invalid",None),("domain","192.0.2.45",None),
    ("domain","xn--bcher-kva.invalid","xn--bcher-kva.invalid"),("domain","bad name.invalid",None),
])
def test_normalization(kind,value,expected):
    assert normalize(kind,value)==expected


def test_import_and_lookup_roles(soc_api,headers_for):
    c,_=soc_api;h=headers_for
    assert c.get(PATH).status_code==401
    for role in ("viewer","analyst"):
        assert c.post(PATH+"/import",headers=h(role),json={"indicators":[indicator()]}).status_code==403
    assert add(c,h,indicator(),indicator(value="::ffff:192.0.2.45",source="Duplicate"),
               indicator(kind="domain",value="EXAMPLE.INVALID.")).json()=={"accepted":2,"duplicates":1}
    assert add(c,h,indicator(source="Cannot overwrite")).json()=={"accepted":0,"duplicates":1}
    for role in ("admin","viewer","analyst"):
        r=c.get(PATH+"/lookup",headers=h(role),params={"kind":"ip","value":"::ffff:192.0.2.45"}).json()
        assert r["indicator"]["source"]=="Authorized isolated test"
        assert r["indicator"]["value"]=="192.0.2.45"
    assert c.get(PATH+"/lookup",headers=h("viewer"),params={"kind":"domain","value":"unlisted.invalid"}).json()["indicator"] is None
    assert len(c.get(PATH,headers=h("viewer"),params={"kind":"domain"}).json())==1
    assert len(c.get(PATH,headers=h("viewer"),params={"limit":1,"offset":1}).json())==1


def test_import_atomic_validation(soc_api,headers_for):
    c,_=soc_api;h=headers_for
    for bad in [indicator(value="http://invalid"),indicator(kind="hash"),indicator(confidence="critical"),
                indicator(source=" "),indicator(extra="x")]:
        assert add(c,h,indicator(),bad).status_code==422
        assert c.get(PATH,headers=h("admin")).json()==[]
    assert add(c,h,*[indicator()]*101).status_code==422


def test_lifecycle_and_version(soc_api,headers_for):
    c,_=soc_api;h=headers_for
    assert add(c,h,indicator()).status_code==200
    i=c.get(PATH,headers=h()).json()[0]; url=f"{PATH}/{i['id']}/access"
    for role in ("analyst","viewer"):
        assert c.post(url,headers=h(role),json={"active":False,"version":0}).status_code==403
    r=c.post(url,headers=h(),json={"active":False,"version":0})
    assert r.status_code==200 and not r.json()["active"]
    assert c.post(url,headers=h(),json={"active":True,"version":0}).status_code==409
    next=c.post(url,headers=h(),json={"active":True,"version":1}).json()
    assert next["active"] and next["version"]==2 and next["active_since"]>=i["active_since"]
    assert next["created_at"]==i["created_at"] and next["source"]==i["source"]


def ingest(c,key,rows):
    r=c.post("/api/v1/events/batch",headers=key,json={"events":rows})
    assert r.status_code==200,r.text
    return r.json()

def test_exact_matching_dedup_and_provenance(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for
    reg,key=collector_factory()
    assert add(c,h,indicator(),indicator(kind="domain",value="example.invalid",confidence="high")).status_code==200
    now=datetime.now(timezone.utc)+timedelta(seconds=2)
    at=now.isoformat()
    def tcp(rid,remote,local="10.0.0.1"):
        return event_factory(record_id=rid,event_id=65000,channel="CYBERNEX/Network",provider="CYBERNEX-TCP",
                             event_time=at,event_data={"RemoteAddress":remote,"LocalAddress":local})
    def dns(rid,value):
        return event_factory(record_id=rid,event_id=3008,channel="Microsoft-Windows-DNS-Client/Operational",
                             provider="Microsoft-Windows-DNS-Client",event_time=at,event_data={"QueryName":value})
    events=[tcp(1,"::ffff:192.0.2.45"),tcp(2,"192.0.2.45"),tcp(3,"192.0.2.46","192.0.2.45"),
            dns(4,"EXAMPLE.INVALID."),dns(5,"sub.example.invalid"),
            event_factory(record_id=6,event_time=at,event_data={"IpAddress":"192.0.2.45"}),
            event_factory(record_id=7,event_time=at,provider="Unrelated",event_data={"IpAddress":"192.0.2.45"}),
            event_factory(record_id=8,event_time=at, event_id=5157,
                          event_data={"SourceAddress":"192.0.2.2","DestAddress":"192.0.2.45"})]
    assert ingest(c,key,events)["accepted"]==8
    assert ingest(c,key,events)["duplicates"]==8
    assert run(engine,now+timedelta(seconds=1))==dict(scanned=7,matched=5,created=4)
    assert run(engine,now+timedelta(seconds=1))["created"]==0
    alerts=c.get("/api/v1/alerts",headers=h("viewer"),params={"rule_id":"CNX-008"}).json()
    details=[c.get(f"/api/v1/alerts/{a['id']}",headers=h("viewer")).json() for a in alerts]
    by_field={a["intel_matches"][0]["field"]:a for a in details}
    assert set(by_field)=={"RemoteAddress","QueryName","IpAddress","DestAddress"}
    tcp_match=by_field["RemoteAddress"]
    assert tcp_match["origin"]["ip"] is None and tcp_match["source_ip"] is None
    assert tcp_match["intel_matches"][0]["value"]=="192.0.2.45"
    assert by_field["QueryName"]["severity"]=="high" and by_field["QueryName"]["origin"]["ip"] is None
    assert by_field["IpAddress"]["origin"]["ip"]=="192.0.2.45"
    assert by_field["DestAddress"]["origin"]["ip"]=="192.0.2.2"
    assert all(a["asset_id"]==reg["collector"]["asset_id"] for a in alerts)
    # Disabling does not erase immutable alert evidence.
    for i in c.get(PATH,headers=h()).json():
        assert c.post(f"{PATH}/{i['id']}/access",headers=h(),json={"active":False,"version":i["version"]}).status_code==200
    assert run(engine,now+timedelta(seconds=2))["created"]==0
    assert c.get(f"/api/v1/alerts/{tcp_match['id']}",headers=h("viewer")).json()["intel_matches"]==tcp_match["intel_matches"]
    observations=c.get("/api/v1/network/observations",headers=h("viewer")).json()
    assert any(a["rule_id"]=="CNX-008" for x in observations for a in x["related_alerts"])


def test_no_retroactive_or_stale_or_future_matches(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for;_,key=collector_factory()
    past=datetime.now(timezone.utc)-timedelta(minutes=5)
    assert add(c,h,indicator()).status_code==200
    now=datetime.now(timezone.utc)+timedelta(seconds=1)
    data={"IpAddress":"192.0.2.45"}
    ingest(c,key,[event_factory(record_id=rid,event_time=at.isoformat(),event_data=data)
                  for rid,at in enumerate([past,now-timedelta(hours=2),now+timedelta(minutes=5)],1)])
    assert run(engine,now)["created"]==0
    # After activation but more than one hour old at scan time: no backfill.
    ingest(c,key,[event_factory(record_id=4,event_time=now.isoformat(),event_data=data)])
    assert run(engine,now+timedelta(hours=2))["created"]==0


def test_separate_asset_and_bucket(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for;_,key1=collector_factory();_,key2=collector_factory()
    assert add(c,h,indicator()).status_code==200
    now=datetime.now(timezone.utc).replace(second=0,microsecond=0)+timedelta(minutes=1)
    def event(rid,at):
        return event_factory(record_id=rid,event_time=at.isoformat(),event_data={"IpAddress":"192.0.2.45"})
    ingest(c,key1,[event(1,now),event(2,now+timedelta(minutes=15))])
    ingest(c,key2,[event(1,now)])
    assert run(engine,now+timedelta(minutes=16))["created"]==3
    assert run(engine,now+timedelta(minutes=16))["created"]==0


def test_threat_migration(tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"migration.db"))
    Base.metadata.create_all(engine,tables=[t for t in Base.metadata.sorted_tables if t.name not in {"threat_indicators","threat_matches","threat_indicator_audit","threat_reputation_policies","threat_reputation_checks"}])
    with engine.begin() as conn:
        conn.exec_driver_sql("INSERT INTO roles (id,name,description) VALUES (1,'admin','existing')")
        p=Path(__file__).resolve().parents[1]/"migrations/versions/0008_threat_intelligence.py"
        spec=importlib.util.spec_from_file_location("threat_migration",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        with Operations.context(MigrationContext.configure(conn)):m.upgrade()
        assert {"threat_indicators","threat_matches"}<=set(inspect(conn).get_table_names())
        assert conn.exec_driver_sql("SELECT name FROM roles WHERE id=1").scalar()=="admin"
    engine.dispose()
