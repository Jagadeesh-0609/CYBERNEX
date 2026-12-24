"""Threat hunting against authenticated, ingested evidence in isolated databases."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session

from app.api.hunting import HuntRequest, decode_cursor, search_statement
from app.models import SecurityEvent
from app.models.alert import DetectionAlert, AlertActivity
from app.models.event import EventSecondCount

URL = "/api/v1/events/hunt"
NOW = datetime(2026, 12, 24, 7, 0, tzinfo=timezone.utc)
RANGE = {"start_utc":(NOW-timedelta(days=1)).isoformat(),"end_utc":NOW.isoformat()}
SECURITY = "Microsoft-Windows-Security-Auditing"


@pytest.fixture
def hunt_lab(soc_api, headers_for, collector_factory, event_factory):
    client, engine = soc_api
    c1, key1 = collector_factory()
    c2, key2 = collector_factory(name="second")
    def add(record, *, delta=-1, second=False, fields=None, **extra):
        payload=event_factory(record_id=record, event_time=(NOW+timedelta(minutes=delta)).isoformat(),
            event_data=fields if fields is not None else {}, **extra)
        res=client.post("/api/v1/events/batch",headers=key2 if second else key1,json={"events":[payload]})
        assert res.status_code==200,res.text
        assert res.json()["accepted"]==1,res.text
        with Session(engine) as db:
            return db.scalar(select(SecurityEvent.id).where(SecurityEvent.record_id==record))
    ids={}
    ids["before"]=add(1,delta=-1440.001)
    ids["start"]=add(2,delta=-1440,fields={"TargetUserName":"alice","IpAddress":"192.0.2.1"})
    ids["alice"]=add(3,delta=-5,fields={"TargetUserName":"Alice","IpAddress":"192.0.2.10",
        "NewProcessName":"C:\\Windows\\example.exe","Other":"secret-unsearched"},level=4)
    ids["alicia"]=add(4,delta=-5,fields={"TargetUserName":"Alicia","IpAddress":"192.0.2.100"},computer="other-host")
    ids["literal"]=add(5,delta=-3,fields={"SubjectUserName":"pre%_!post","Other":"alice"})
    ids["dns"]=add(6,delta=-2,second=True,event_id=3008,channel="Microsoft-Windows-DNS-Client/Operational",
        provider="Microsoft-Windows-DNS-Client",fields={"QueryName":"Example.invalid"})
    ids["ids"]=add(7,delta=-1,second=True,event_id=65001,channel="CYBERNEX/Network",provider="Suricata-EVE",
        fields={"src_ip":"192.0.2.10","dest_ip":"198.51.100.1","signature":"Example signature"})
    ids["file"]=add(8,delta=-1,second=True,event_id=65002,channel="CYBERNEX/File",provider="CYBERNEX-FileHash",
        fields={"Sha256":"a"*64,"FileName":"file.txt","SizeBytes":"12","CollectionMethod":"explicit-local-file"})
    ids["end"]=add(9,delta=0)
    ids["after"]=add(10,delta=1)
    def request(role="admin", **override):
        r=client.post(URL,headers=headers_for(role),json=RANGE|override)
        assert r.status_code==200,r.text
        assert r.headers["cache-control"]=="no-store"
        return r.json()
    return client,engine,headers_for,c1["collector"],c2["collector"],ids,add,request


def result_ids(response):
    return [x["id"] for x in response["items"]]


@pytest.mark.parametrize("role",["admin","analyst","viewer"])
def test_auth_and_time_range(hunt_lab,role):
    client,_,_,_,_,ids,_,request=hunt_lab
    assert client.post(URL,json=RANGE).status_code==401
    data=request(role)
    assert result_ids(data)==[ids[k] for k in ("file","ids","dns","literal","alicia","alice","start")]
    assert data["next_cursor"] is None
    assert datetime.fromisoformat(data["start_utc"])==NOW-timedelta(days=1)
    assert datetime.fromisoformat(data["end_utc"])==NOW
    assert data["items"][0]["event_data"]["Sha256"]=="a"*64
    assert "fingerprint" not in data["items"][0] and "token_hash" not in data["items"][0]


def test_combined_metadata_filters(hunt_lab):
    _,_,_,c1,c2,ids,_,request=hunt_lab
    assert result_ids(request(event_id=4625,asset_id=c1["asset_id"],collector_id=c1["id"],
        computer="TEST-ENDPOINT",channel="security",provider=SECURITY.lower(),level=4))==[ids["alice"]]
    assert result_ids(request(event_id=4625,asset_id=c2["asset_id"]))==[]
    assert result_ids(request(channel="CYBERNEX/Network",asset_id=c2["asset_id"]))==[ids["ids"]]
    assert result_ids(request(channel="%"))==[]
    assert result_ids(request(computer="test_endpo%"))==[]


@pytest.mark.parametrize("scope,keyword,match,keys",[
    ("account","ALICE","exact",["alice","start"]),
    ("account","alic","contains",["alicia","alice","start"]),
    ("ip","192.0.2.10","exact",["ids","alice"]),
    ("ip","192.0.2.10","contains",["ids","alicia","alice"]),
    ("dns","example.invalid","exact",["dns"]),
    ("file","a"*64,"exact",["file"]),
    ("file","file.txt","contains",["file"]),
    ("process","example.exe","contains",["alice"]),
    ("signature","example","contains",["ids"]),
    ("metadata","other-host","exact",["alicia"]),
    ("account","%_!","contains",["literal"]),
    ("any","secret-unsearched","contains",[]),
    ("any","TargetUserName","contains",[]),
    ("account","' OR 1=1 --","contains",[]),
    ("metadata","%","contains",[]),
    ("any","null","exact",[]),
])
def test_literal_scoped_search(hunt_lab,scope,keyword,match,keys):
    _,_,_,_,_,ids,_,request=hunt_lab
    assert result_ids(request(scope=scope,keyword=keyword,match=match))==[ids[k] for k in keys]


def test_keyset_ties_new_backdated_records_and_filter_binding(hunt_lab):
    client,_,headers,_,_,ids,add,request=hunt_lab
    first=request(limit=1)
    assert result_ids(first)==[ids["file"]]
    assert first["next_cursor"]
    late=add(11,delta=-0.5)
    assert result_ids(request(limit=1,cursor=first["page_cursor"]))==result_ids(first)
    next_page=request(limit=1,cursor=first["next_cursor"])
    assert result_ids(next_page)==[ids["ids"]]
    gathered=result_ids(first)+result_ids(next_page)
    cursor=next_page["next_cursor"]
    while cursor:
        part=request(limit=2,cursor=cursor)
        gathered+=result_ids(part)
        cursor=part["next_cursor"]
    assert gathered==[ids[k] for k in ("file","ids","dns","literal","alicia","alice","start")]
    assert late in result_ids(request())
    for patch in ({"event_id":4625},{"keyword":"alice"},{"start_utc":(NOW-timedelta(hours=6)).isoformat()},
                  {"cursor":"!!!"},{"cursor":"eyJrZXkiOiJ4In0="}):
        r=client.post(URL,headers=headers(),json=RANGE|{"cursor":first["next_cursor"]}|patch)
        assert r.status_code==422


@pytest.mark.parametrize("patch",[
    {"start_utc":"2026-12-23T07:00:00"},
    {"start_utc":NOW.isoformat()},
    {"end_utc":(NOW-timedelta(days=2)).isoformat()},
    {"start_utc":(NOW-timedelta(days=31)).isoformat()},
    {"event_id":65536},
    {"event_id":-1},
    {"level":256},
    {"asset_id":0},
    {"collector_id":9223372036854775808},
    {"limit":101},
    {"limit":0},
    {"keyword":"x"*256},
    {"keyword":"   "},
    {"scope":"arbitrary.payload"},
    {"match":"regex"},
    {"channel":"x"*101},
    {"sql":"SELECT * FROM users"},
])
def test_input_bounds(hunt_lab,patch):
    client,_,headers,_,_,_,_,_=hunt_lab
    assert client.post(URL,headers=headers(),json=RANGE|patch).status_code==422


def test_read_only_and_legacy_events(hunt_lab):
    client,engine,headers,_,_,ids,_,request=hunt_lab
    def state():
        with Session(engine) as db:
            return (db.scalar(select(func.count()).select_from(SecurityEvent)),
                    db.scalar(select(func.sum(EventSecondCount.n))),
                    db.scalar(select(func.count()).select_from(DetectionAlert)),
                    db.scalar(select(func.count()).select_from(AlertActivity)))
    before=state()
    assert before==(10,10,0,0)
    request(scope="account",keyword="alice")
    request(role="viewer")
    assert state()==before
    old=client.get("/api/v1/events?event_id=4625&limit=100",headers=headers()).json()
    assert isinstance(old,list) and ids["alice"] in [x["id"] for x in old]


def test_time_zone_and_empty_response(hunt_lab):
    _,_,_,_,_,ids,_,request=hunt_lab
    after=(NOW-timedelta(days=1)).astimezone(timezone(timedelta(hours=5,minutes=30)))
    response=request(start_utc=after.isoformat(),end_utc=NOW.astimezone(timezone(timedelta(hours=5,minutes=30))).isoformat())
    assert ids["start"] in result_ids(response)
    empty=request(collector_id=99999)
    assert empty["items"]==[] and empty["next_cursor"] is None


def test_mysql_bound_sql():
    query=HuntRequest(**RANGE,keyword="x%_!",scope="account",match="exact")
    compiled=search_statement(query,100).compile(dialect=mysql.dialect())
    sql=str(compiled)
    assert "MAX_EXECUTION_TIME(5000)" in sql and "JSON_EXTRACT" in sql
    assert "ESCAPE '!'" in sql and "LIMIT" in sql and "OFFSET" not in sql
    assert "x%_!" not in sql and "x!%!_!!" in compiled.params.values()
    assert decode_cursor(query) is None

def test_empty_watermark_and_query_stability(soc_api, headers_for, collector_factory, event_factory):
    client,_=soc_api
    h=headers_for()
    first=client.post(URL,headers=h,json=RANGE).json()
    assert first["items"]==[] and first["next_cursor"] is None
    _,key=collector_factory()
    e=event_factory(event_time=(NOW-timedelta(minutes=1)).isoformat())
    assert client.post("/api/v1/events/batch",headers=key,json={"events":[e]}).status_code==200
    assert client.post(URL,headers=h,json=RANGE|{"cursor":first["page_cursor"]}).json()["items"]==[]
    assert len(client.post(URL,headers=h,json=RANGE).json()["items"])==1
