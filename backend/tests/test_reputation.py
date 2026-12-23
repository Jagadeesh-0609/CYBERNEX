"""Provider transport, consent, audit, cache, and alert integration; no live calls."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from importlib.util import spec_from_file_location, module_from_spec
from urllib.error import HTTPError
from urllib.parse import urlparse, parse_qs

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session
from app.models import Base, IndicatorAudit, ReputationCheck, ReputationPolicy, ThreatIndicator, ThreatMatch
from app.reputation import eligible, fetch_report, run_once, configured_keys
from app.threat_intelligence import scan_threats

PATH="/api/v1/threat-intelligence"
IP="8.8.8.8"  # Public example; offline mocked transport only, no actual lookup.
FAKE_KEY="TEST_ONLY_DO_NOT_LOG_THIS"
def clock():
    return datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(seconds=1)

def add(c,h,value=IP,kind="ip"):
    r=c.post(PATH+"/import",headers=h("admin"),json={"indicators":[dict(kind=kind,value=value,
         confidence="low",source="Authorized isolated fixture",note="Never sent externally")]})
    assert r.status_code==200,r.text
    return c.get(PATH+"/lookup",headers=h("viewer"),params={"kind":kind,"value":value}).json()["indicator"]

def policy(c,h,i,provider="virustotal",enabled=True,version=0,consent=True,role="admin"):
    return c.post(f"{PATH}/{i['id']}/reputation",headers=h(role),json=dict(provider=provider,enabled=enabled,
                  version=version,confirm_public=consent))

def vt(value=IP,kind="ip"):
    return {"data":{"id":value,"type":"ip_address" if kind=="ip" else "domain","attributes":{
        "last_analysis_stats":{"malicious":2,"suspicious":1,"harmless":50,"undetected":15,"timeout":0},
        "last_analysis_date":1760000000,"private_raw":"DO_NOT_STORE"}}}

def abuse(value=IP):
    return {"data":{"ipAddress":value,"isPublic":True,"abuseConfidenceScore":37,"totalReports":4,
                    "reports":[{"comment":"DO_NOT_STORE"}]}}

def transport(req):
    parsed=urlparse(req.full_url)
    headers={k.lower():v for k,v in req.header_items()}
    assert parsed.scheme=="https" and req.get_method()=="GET"
    assert FAKE_KEY not in req.full_url and "Never sent externally" not in req.full_url
    if parsed.hostname=="www.virustotal.com":
        assert headers["x-apikey"]==FAKE_KEY and parsed.path=="/api/v3/ip_addresses/"+IP
        return vt()
    assert parsed.hostname=="api.abuseipdb.com" and headers["key"]==FAKE_KEY
    assert parsed.path=="/api/v2/check" and parse_qs(parsed.query)=={"ipAddress":[IP],"maxAgeInDays":["30"]}
    return abuse()

@pytest.mark.parametrize("provider,kind,value,expected",[
    ("virustotal","ip",IP,True),("abuseipdb","ip","1.1.1.1",True),
    ("virustotal","ip","192.0.2.45",False),("abuseipdb","ip","10.0.0.1",False),
    ("abuseipdb","ip","100.64.0.1",False),("virustotal","ip","127.0.0.1",False),
    ("virustotal","ip","fc00::1",False),("virustotal","ip","192.168.52.128",False),
    ("virustotal","domain","host.local",False),("virustotal","domain","example.invalid",False),
    ("virustotal","domain","example.org",False),("abuseipdb","domain","www.iana.org",False),
    ("virustotal","domain","www.iana.org",True),("unknown","ip",IP,False),
])
def test_eligibility(provider,kind,value,expected):
    assert eligible(provider,kind,value)==expected


def test_transport_exact_and_minimal():
    for provider in ("virustotal","abuseipdb"):
        status,summary=fetch_report(provider,"ip",IP,FAKE_KEY,transport)
        assert status=="ok"
        assert "DO_NOT_STORE" not in str(summary) and FAKE_KEY not in str(summary)
    assert fetch_report("virustotal","ip","192.0.2.45",FAKE_KEY,
                        lambda _:pytest.fail("Private/special address sent"))==("ineligible",None)
    def domain(req):
        assert req.full_url=="https://www.virustotal.com/api/v3/domains/www.iana.org"
        return vt("www.iana.org","domain")
    assert fetch_report("virustotal","domain","www.iana.org",FAKE_KEY,domain)[0]=="ok"


@pytest.mark.parametrize("code,status",[(401,"auth_error"),(403,"auth_error"),(402,"plan_restricted"),
                                         (404,"not_found"),(429,"rate_limited"),(500,"http_error"),
                                         (302,"http_error")])
def test_http_error_status(code,status):
    def failure(req):
        raise HTTPError(req.full_url,code,"SECRET BODY",{},None)
    assert fetch_report("virustotal","ip",IP,FAKE_KEY,failure)==(status,None)


def test_invalid_provider_data():
    for payload in [vt("1.1.1.1"),{"data":{}},vt() | {"data":None}]:
        assert fetch_report("virustotal","ip",IP,FAKE_KEY,lambda _:payload)==("invalid_response",None)
    invalid=abuse(); invalid["data"]["abuseConfidenceScore"]=101
    assert fetch_report("abuseipdb","ip",IP,FAKE_KEY,lambda _:invalid)==("invalid_response",None)
    assert fetch_report("abuseipdb","ip",IP,FAKE_KEY,lambda _:{"data":{"isPublic":True}})==("invalid_response",None)
    def timeout(_): raise TimeoutError()
    assert fetch_report("abuseipdb","ip",IP,FAKE_KEY,timeout)==("network_error",None)


def test_consent_and_roles(soc_api,headers_for):
    c,engine=soc_api;h=headers_for
    i=add(c,h);private=add(c,h,"192.0.2.45")
    assert c.get(f"{PATH}/{i['id']}/reputation").status_code==401
    assert policy(c,h,i,role="viewer").status_code==403
    assert policy(c,h,i,role="analyst").status_code==403
    assert policy(c,h,private).status_code==422
    assert policy(c,h,i,consent=False).status_code==422
    assert run_once(engine,{"virustotal":FAKE_KEY},clock(),lambda _:pytest.fail("Not approved"))=={"virustotal":"idle"}
    assert policy(c,h,i).status_code==200
    assert policy(c,h,i).status_code==409
    assert policy(c,h,i,enabled=False,version=0).status_code==409
    assert policy(c,h,i,enabled=False,version=1,consent=False).status_code==200
    assert run_once(engine,{"virustotal":FAKE_KEY},clock(),lambda _:pytest.fail("Revoked"))=={"virustotal":"idle"}
    for role in ("analyst","viewer"):
        assert c.get(f"{PATH}/{i['id']}/audit",headers=h(role)).status_code==200


def test_worker_cache_and_audit(soc_api,headers_for):
    c,engine=soc_api;h=headers_for;i=add(c,h)
    for p in ("virustotal","abuseipdb"):
        assert policy(c,h,i,p).status_code==200
    at=clock()
    keys={p:FAKE_KEY for p in ("virustotal","abuseipdb")}
    assert run_once(engine,keys,at,transport,clock=lambda:at)=={"virustotal":"ok","abuseipdb":"ok"}
    assert run_once(engine,keys,at+timedelta(seconds=10),lambda _:pytest.fail("Cache ignored"))=={"virustotal":"idle","abuseipdb":"idle"}
    from app.reputation import reputation_view
    with Session(engine) as db:
        views=reputation_view(db,db.get(ThreatIndicator,i["id"]),at)
        assert all(x["fresh"] for x in views)
        assert views[0]["latest"]["summary"]["malicious"]==2 and views[1]["latest"]["summary"]["abuse_confidence"]==37
        assert FAKE_KEY not in str(views) and "DO_NOT_STORE" not in str(views)
        assert not any(x["fresh"] for x in reputation_view(db,db.get(ThreatIndicator,i["id"]),at+timedelta(days=2)))
    assert c.post(f"{PATH}/{i['id']}/access",headers=h("admin"),json={"active":False,"version":0}).status_code==200
    assert c.post(f"{PATH}/{i['id']}/access",headers=h("admin"),json={"active":True,"version":1}).status_code==200
    assert run_once(engine,keys,at+timedelta(days=2),lambda _:pytest.fail("Reactivated without permission"))=={"virustotal":"idle","abuseipdb":"idle"}
    history=c.get(f"{PATH}/{i['id']}/audit",headers=h("viewer")).json()
    assert [r["action"] for r in history].count("reputation_revoked")==2
    assert {"created","activated","deactivated","reputation_approved","reputation_revoked"}=={r["action"] for r in history}
    assert len(c.get(f"{PATH}/{i['id']}/audit?limit=1",headers=h("viewer")).json())==1
    assert all(r["actor_id"] for r in history)
    assert FAKE_KEY not in str(history)


def test_persistent_rate_limit(soc_api,headers_for):
    c,engine=soc_api;h=headers_for;i=add(c,h);second=add(c,h,"1.1.1.1")
    for j in (i,second):assert policy(c,h,j).status_code==200
    at=clock()
    def rate(req): raise HTTPError(req.full_url,429,"quota",{},None)
    assert run_once(engine,{"virustotal":FAKE_KEY},at,rate,clock=lambda:at)=={"virustotal":"rate_limited"}
    assert run_once(engine,{"virustotal":FAKE_KEY},at+timedelta(hours=2),lambda _:pytest.fail("Provider cooldown ignored"))=={"virustotal":"idle"}
    with Session(engine) as db:
        assert len(list(db.scalars(select(ReputationCheck))))==1


def test_snapshot_at_detection_is_immutable(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for;_,key=collector_factory()
    i=add(c,h);assert policy(c,h,i).status_code==200
    at=clock()
    assert run_once(engine,{"virustotal":FAKE_KEY},at,transport,clock=lambda:at)=={"virustotal":"ok"}
    row=event_factory(record_id=951,event_time=(at+timedelta(seconds=1)).replace(tzinfo=timezone.utc).isoformat(),
                      event_data={"IpAddress":IP})
    assert c.post("/api/v1/events/batch",headers=key,json={"events":[row]}).status_code==200
    with Session(engine) as db,db.begin():
        assert scan_threats(db,at+timedelta(seconds=2))["created"]==1
        match=db.scalar(select(ThreatMatch))
        assert match.indicators[0]["reputation"][0]["summary"]["malicious"]==2
        alert_id=match.alert_id
    assert policy(c,h,i,enabled=False,version=1,consent=False).status_code==200
    alert=c.get(f"/api/v1/alerts/{alert_id}",headers=h("viewer")).json()
    assert alert["severity"]=="low" and alert["intel_matches"][0]["reputation"][0]["summary"]["malicious"]==2


def test_external_worker_requires_opt_in(monkeypatch):
    monkeypatch.setenv("CYBERNEX_VIRUSTOTAL_API_KEY",FAKE_KEY)
    monkeypatch.delenv("CYBERNEX_REPUTATION_ENABLED",raising=False)
    assert configured_keys()=={}
    monkeypatch.setenv("CYBERNEX_REPUTATION_ENABLED","1")
    assert configured_keys()["virustotal"]==FAKE_KEY


def test_migration_baseline(tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"migration.db"))
    excluded={"threat_indicator_audit","threat_reputation_policies","threat_reputation_checks"}
    Base.metadata.create_all(engine,tables=[t for t in Base.metadata.sorted_tables if t.name not in excluded])
    with engine.begin() as conn:
        conn.exec_driver_sql("INSERT INTO roles (id,name,description) VALUES (1,'admin','existing')")
        conn.exec_driver_sql("INSERT INTO users (id,full_name,email,password_hash,role_id,is_active,version,created_at,updated_at) VALUES (1,'Existing','existing@example.invalid','fixture',1,1,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
        conn.exec_driver_sql("INSERT INTO threat_indicators (id,kind,value,source,confidence,note,active,version,created_by,updated_by,created_at,updated_at,active_since) VALUES (1,'ip','192.0.2.45','existing','low','',1,2,1,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
        p=Path(__file__).resolve().parents[1]/"migrations/versions/0009_reputation.py"
        spec=spec_from_file_location("migration",p);m=module_from_spec(spec);spec.loader.exec_module(m)
        with Operations.context(MigrationContext.configure(conn)):m.upgrade()
        assert excluded<=set(inspect(conn).get_table_names())
        assert conn.exec_driver_sql("SELECT action,actor_id FROM threat_indicator_audit").one()==("migration_baseline",None)
        assert conn.exec_driver_sql("SELECT value FROM threat_indicators").scalar()=="192.0.2.45"
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM threat_reputation_policies").scalar()==0
    engine.dispose()


def test_daily_ceiling(soc_api,headers_for):
    c,engine=soc_api;h=headers_for;i=add(c,h)
    assert policy(c,h,i).status_code==200
    at=clock()
    with Session(engine) as db,db.begin():
        db.add_all([ReputationCheck(indicator_id=i["id"],provider="virustotal",policy_version=1,
                    started_at=at-timedelta(minutes=2*n+2),finished_at=at-timedelta(minutes=2*n+2),
                    status="ok",summary={"malicious":0}) for n in range(30)])
    assert run_once(engine,{"virustotal":FAKE_KEY},at,lambda _:pytest.fail("Daily cap ignored"))=={"virustotal":"idle"}
