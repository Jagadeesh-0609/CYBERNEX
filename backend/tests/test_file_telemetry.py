"""File metadata ingestion, exact matching and optional hash reports (isolated)."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from urllib.error import HTTPError

import pytest
from sqlalchemy.orm import Session

from app.file_telemetry import normalize_sha256, CHANNEL, PROVIDER, EVENT_ID
from app.reputation import eligible, fetch_report, run_once
from app.threat_intelligence import scan_threats

PATH="/api/v1/threat-intelligence"
HASH=sha256(b"").hexdigest()
OTHER=sha256(b"other").hexdigest()
KEY="fixture-secret-only"

def now():
    return datetime.now(timezone.utc)+timedelta(seconds=1)

def fields(**kw):
    return dict(Sha256=HASH.upper(),FileName="cnx-test.txt",SizeBytes="0",CollectionMethod="explicit-local-file") | kw

def event(factory, record=1, **kw):
    return factory(**(dict(record_id=record,event_id=EVENT_ID,channel=CHANNEL,provider=PROVIDER,
                          event_time=now().isoformat(),event_data=fields()) | kw))

def send(c,key,*rows):
    return c.post("/api/v1/events/batch",headers=key,json={"events":list(rows)})

def add(c,h,value=HASH):
    response=c.post(PATH+"/import",headers=h("admin"),json={"indicators":[dict(kind="sha256",value=value,
                  source="Authorized fixture (not malicious)",confidence="low",note="Controlled empty file")]})
    assert response.status_code==200,response.text
    return c.get(PATH+"/lookup",params={"kind":"sha256","value":value},headers=h("viewer")).json()["indicator"]

def scan(engine, at=None):
    with Session(engine) as db,db.begin():
        return scan_threats(db,at or now()+timedelta(seconds=2))

def approve(c,h,i,provider="virustotal",consent=True,role="admin"):
    return c.post(f"{PATH}/{i['id']}/reputation",headers=h(role),
                  json=dict(provider=provider,enabled=True,confirm_public=consent,version=0))

def report():
    return {"data":{"type":"file","id":HASH,"attributes":{
        "sha256":HASH,"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":2,"undetected":15,"type-unsupported":8},
        "last_analysis_date":1760000000,"names":["private_name_not_stored"],"sandbox_verdicts":{"secret":"raw"}}}}

@pytest.mark.parametrize("value,expected",[(HASH,HASH),(HASH.upper(),HASH),("  "+HASH+"  ",HASH),
    ("a"*32,None),("a"*40,None),("g"*64,None),("a"*65,None),("é"*64,None),("",None),(12,None)])
def test_hash_normalization(value,expected):
    assert normalize_sha256(value)==expected

@pytest.mark.parametrize("field,value",[
    ("Sha256","a"*40),("FileName",r"C:\secret\file.txt"),("FileName","../file"),("FileName",""),
    ("FileName","bad\nname"),("FileName","a"*256),("SizeBytes","104857601"),("SizeBytes","-1"),
    ("SizeBytes","1.0"),("SizeBytes","001"),("CollectionMethod","execution"),("Contents","raw"),
    ("SourceAddress","8.8.8.8"),("FullPath",r"C:\secret")])
def test_invalid_file_metadata(soc_api,collector_factory,event_factory,field,value):
    c,_=soc_api;_,key=collector_factory()
    r=send(c,key,event(event_factory,event_data=fields(**{field:value})))
    assert r.status_code==422

def test_reserved_type_and_collector_auth(soc_api,headers_for,collector_factory,event_factory):
    c,_=soc_api;_,key=collector_factory()
    assert send(c,headers_for("admin"),event(event_factory)).status_code==401
    for override in (dict(provider="Other"),dict(channel="Security"),dict(event_id=65001),dict(channel=CHANNEL.lower())):
        assert send(c,key,event(event_factory,**override)).status_code==422

def test_file_listing_matching_duplicate_and_roles(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for;reg,key=collector_factory();asset=reg["collector"]["asset_id"]
    assert c.get(PATH+"/file-observations").status_code==401
    i=add(c,h,HASH.upper()); assert i["value"]==HASH
    assert add(c,h)["id"]==i["id"]
    assert c.get(PATH,headers=h("viewer"),params={"kind":"sha256"}).json()[0]["id"]==i["id"]
    observation=event(event_factory)
    other=event(event_factory,2,event_data=fields(Sha256=OTHER))
    unrelated=event(event_factory,3,channel="System",provider="Other",event_data=fields())
    assert send(c,key,observation,other,unrelated).json()["accepted"]==3
    assert send(c,key,observation).json()["duplicates"]==1
    assert scan(engine)==dict(scanned=2,matched=1,created=1)
    assert scan(engine)["created"]==0
    for role in ("admin","analyst","viewer"):
        rows=c.get(PATH+"/file-observations",headers=h(role),params={"asset_id":asset}).json()
        assert len(rows)==2
        match=next(x for x in rows if x["sha256"]==HASH)
        assert match["file_name"]=="cnx-test.txt" and match["size_bytes"]==0
        assert match["collection_method"]=="explicit-local-file" and len(match["alert_ids"])==1
        assert next(x for x in rows if x["sha256"]==OTHER)["alert_ids"]==[]
        assert len(c.get(PATH+"/file-observations",headers=h(role),params={"limit":1,"offset":1}).json())==1
        assert c.get(PATH+"/file-observations",headers=h(role),params={"asset_id":asset+999}).json()==[]
    aid=match["alert_ids"][0]
    alert=c.get(f"/api/v1/alerts/{aid}",headers=h("viewer")).json()
    assert alert["rule_id"]=="CNX-008" and alert["source_ip"] is None and alert["origin"]["ip"] is None
    m=alert["intel_matches"][0]
    assert m["kind"]=="sha256" and m["value"]==HASH and m["file"]=={"name":"cnx-test.txt","size_bytes":0,"method":"explicit-local-file"}
    assert c.post(f"{PATH}/{i['id']}/access",headers=h(),json=dict(active=False,version=0)).status_code==200
    assert send(c,key,event(event_factory,4)).status_code==200
    assert scan(engine)["created"]==0
    assert c.get(f"/api/v1/alerts/{aid}",headers=h("viewer")).json()["intel_matches"]==alert["intel_matches"]

def test_no_retroactive_hash_match(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;_,key=collector_factory()
    assert send(c,key,event(event_factory,event_time=(now()-timedelta(minutes=5)).isoformat())).status_code==200
    add(c,headers_for)
    assert scan(engine)["created"]==0

def test_hash_lookup_consent_and_worker(soc_api,headers_for,collector_factory,event_factory):
    c,engine=soc_api;h=headers_for;_,key=collector_factory()
    i=add(c,h)
    assert eligible("virustotal","sha256",HASH)
    assert not eligible("abuseipdb","sha256",HASH)
    assert approve(c,h,i,"abuseipdb").status_code==422
    assert approve(c,h,i,consent=False).status_code==422
    assert approve(c,h,i,role="analyst").status_code==403
    assert run_once(engine,{"virustotal":KEY},now().replace(tzinfo=None),lambda _:pytest.fail("No consent"))=={"virustotal":"idle"}
    assert approve(c,h,i).status_code==200
    def transport(req):
        assert req.full_url=="https://www.virustotal.com/api/v3/files/"+HASH
        assert req.get_method()=="GET" and req.data is None
        assert KEY not in req.full_url and req.get_header("X-apikey")==KEY
        return report()
    assert run_once(engine,{"virustotal":KEY},datetime.now(timezone.utc).replace(tzinfo=None),transport)=={"virustotal":"ok"}
    result=c.get(PATH+"/lookup",headers=h("viewer"),params={"kind":"sha256","value":HASH}).json()
    assert result["reputation"][0]["fresh"] and "private_name_not_stored" not in str(result)
    assert send(c,key,event(event_factory)).json()["accepted"]==1
    assert scan(engine)["created"]==1
    alert=c.get("/api/v1/alerts",headers=h("viewer")).json()[0]
    detail=c.get(f"/api/v1/alerts/{alert['id']}",headers=h("viewer")).json()
    assert detail["intel_matches"][0]["reputation"][0]["summary"]["malicious"]==0
    assert "private_name_not_stored" not in str(detail)

@pytest.mark.parametrize("change",["type","id","attribute"])
def test_mismatched_provider_identity(change):
    payload=report()
    if change=="type":payload["data"]["type"]="domain"
    if change=="id":payload["data"]["id"]=OTHER
    if change=="attribute":payload["data"]["attributes"]["sha256"]=OTHER
    assert fetch_report("virustotal","sha256",HASH,KEY,lambda _:payload)==("invalid_response",None)

def test_unknown_hash_is_not_clean():
    def missing(req):
        raise HTTPError(req.full_url,404,"Not found",{},None)
    assert fetch_report("virustotal","sha256",HASH,KEY,missing)==("not_found",None)
    assert fetch_report("abuseipdb","sha256",HASH,KEY,lambda _:pytest.fail("hash must not be disclosed"))==("ineligible",None)
