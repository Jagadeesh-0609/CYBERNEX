"""Isolated observation and IDS import tests; never touch the live collector or database."""
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.network_monitor import scan_ids

NOW = datetime(2026,12,23,12,tzinfo=timezone.utc)
OBS = "/api/v1/network/observations"
IMP = "/api/v1/network/ids/import"

def eve(**overrides):
    return {"timestamp":NOW.isoformat(),"sensor":"fixture-sensor","src_ip":"192.0.2.10",
            "dest_ip":"198.51.100.2","src_port":54321,"dest_port":443,"proto":"TCP",
            "signature":"Synthetic IDS integration fixture","signature_id":100001,"severity":2,
            "flow_id":"18446744073709551615"} | overrides

def post_events(client, key, rows):
    r=client.post("/api/v1/events/batch",headers=key,json={"events":rows})
    assert r.status_code==200,r.text
    return r.json()

def test_ids_pipeline_and_replay(soc_api, collector_factory, headers_for):
    client,engine=soc_api
    registration,key=collector_factory()
    for i in range(2):
        r=client.post(IMP,headers=key,json={"alerts":[eve(src_ip="::ffff:192.0.2.10")]})
        assert r.status_code==200,r.text
        assert (r.json()["accepted"],r.json()["duplicates"])==((1,0) if i==0 else (0,1))
    with Session(engine) as db,db.begin():
        assert scan_ids(db,now=NOW+timedelta(seconds=1))["created"]==1
    with Session(engine) as db,db.begin():
        assert scan_ids(db,now=NOW+timedelta(seconds=1))["created"]==0
    h=headers_for("viewer")
    rows=client.get(OBS,headers=h,params={"kind":"ids"}).json()
    assert len(rows)==1
    item=rows[0]
    assert item["source_ip"]=="192.0.2.10" and item["destination_ip"]=="198.51.100.2"
    assert item["source_port"]==54321 and item["destination_port"]==443
    assert item["related_alerts"][0]["basis"]=="trigger"
    alert_id=item["related_alerts"][0]["id"]
    a=client.get(f"/api/v1/alerts/{alert_id}",headers=h).json()
    assert a["rule_id"]=="CNX-007" and a["origin"]["ip"]=="192.0.2.10"
    assert a["severity"]=="medium"
    evidence=client.get(f"/api/v1/alerts/{alert_id}/evidence",headers=h).json()
    assert evidence["events"][0]["event_data"]["dest_ip"]=="198.51.100.2"
    assert item["asset_id"]==registration["collector"]["asset_id"]

def test_roles_and_import_auth(soc_api, collector_factory, headers_for):
    client,_=soc_api
    for role in ("admin","analyst","viewer"):
        h=headers_for(role)
        assert client.get(OBS,headers=h).status_code==200
        assert client.post(IMP,headers=h,json={"alerts":[eve()]}).status_code==401
    assert client.get(OBS).status_code==401
    assert client.post(IMP,json={"alerts":[eve()]}).status_code==401

def test_import_validation(soc_api, collector_factory):
    client,_=soc_api
    _,key=collector_factory()
    for data in [eve(src_ip="bad"),eve(dest_ip="::"),eve(severity=9),eve(dest_port=65536),
                 eve(timestamp="2026-12-23T12:00:00"),eve(payload="raw payload"),eve(flow_id="secret"),
                 eve(signature_id=0),eve(signature=""),eve(signature="X"*513)]:
        assert client.post(IMP,headers=key,json={"alerts":[data]}).status_code==422
    assert client.post(IMP,headers=key,json={"alerts":[]}).status_code==422
    assert client.post(IMP,headers=key,json={"alerts":[eve()]*51}).status_code==422

def test_network_types_and_direction(soc_api, collector_factory, event_factory, headers_for):
    client,_=soc_api
    registration,key=collector_factory()
    at=NOW.isoformat()
    post_events(client,key,[
        event_factory(record_id=1,event_id=65000,channel="CYBERNEX/Network",provider="CYBERNEX-TCP",event_time=at,
                      event_data={"LocalAddress":"10.0.0.1","LocalPort":"52000","RemoteAddress":"198.51.100.2","RemotePort":"443","OwningProcess":"100"}),
        event_factory(record_id=2,event_id=5157,event_time=at,event_data={"SourceAddress":"192.0.2.55","DestAddress":"10.0.0.1","SourcePort":"1234","DestPort":"22","Protocol":"6"}),
        event_factory(record_id=3,event_id=3008,event_time=at,channel="Microsoft-Windows-DNS-Client/Operational",
                      provider="Microsoft-Windows-DNS-Client",event_data={"QueryName":"example.invalid","QueryStatus":"0"}),
        event_factory(record_id=4,event_id=5156,event_time=at,provider="Unrelated",event_data={"SourceAddress":"192.0.2.3"}),
        event_factory(record_id=5,event_id=4624,event_time=at),
    ])
    h=headers_for("analyst")
    rows=client.get(OBS,headers=h).json()
    by={x["kind"]:x for x in rows}
    assert len(rows)==3
    assert by["tcp"]["source_ip"] is None and by["tcp"]["destination_ip"] is None
    assert by["tcp"]["local_port"]==52000 and by["tcp"]["remote_ip"]=="198.51.100.2"
    assert by["tcp"]["direction"]=="Unknown"
    assert by["firewall"]["outcome"]=="Blocked" and by["firewall"]["protocol"]=="TCP"
    assert by["dns"]["detail"]=="example.invalid" and by["dns"]["related_alerts"]==[]
    assert len(client.get(OBS,headers=h,params={"kind":"tcp"}).json())==1
    assert client.get(OBS,headers=h,params={"kind":"ids"}).json()==[]
    assert client.get(OBS,headers=h,params={"asset_id":registration["collector"]["asset_id"]+100}).json()==[]
    assert len(client.get(OBS,headers=h,params={"offset":1,"limit":1}).json())==1

def test_correlation_scoped_by_asset_and_time(soc_api,collector_factory,event_factory,headers_for):
    client,engine=soc_api
    first,key=collector_factory()
    second,key2=collector_factory()
    assert client.post(IMP,headers=key,json={"alerts":[eve()]}).status_code==200
    with Session(engine) as db,db.begin():
        assert scan_ids(db,now=NOW+timedelta(seconds=1))["created"]==1
    data={"LocalAddress":"10.0.0.1","LocalPort":"52000","RemoteAddress":"192.0.2.10","RemotePort":"443"}
    def tcp(rid,delta):
        return event_factory(record_id=rid,event_id=65000,channel="CYBERNEX/Network",provider="CYBERNEX-TCP",
                             event_time=(NOW+timedelta(minutes=delta)).isoformat(),event_data=data)
    post_events(client,key,[tcp(1,4),tcp(2,6)])
    post_events(client,key2,[tcp(3,4)])
    h=headers_for("viewer")
    by={x["record_id"]:x for x in client.get(OBS,headers=h,params={"kind":"tcp"}).json()}
    assert len(by[1]["related_alerts"])==1 and "IP" in by[1]["related_alerts"][0]["basis"]
    assert by[2]["related_alerts"]==[] and by[3]["related_alerts"]==[]

def test_ids_dedup_same_asset_across_collectors(soc_api,collector_factory):
    client,engine=soc_api
    registration,key=collector_factory()
    _,key2=collector_factory(asset_id=registration["collector"]["asset_id"],name="second")
    for k in (key,key2):
        assert client.post(IMP,headers=k,json={"alerts":[eve(severity=1)]}).json()["accepted"]==1
    with Session(engine) as db,db.begin():
        assert scan_ids(db,now=NOW+timedelta(seconds=1))["created"]==1

def test_ordinary_events_do_not_create_ids_alerts(soc_api,collector_factory,event_factory):
    client,engine=soc_api
    _,key=collector_factory()
    post_events(client,key,[event_factory(record_id=1,event_id=65001,event_time=NOW.isoformat(),event_data={"src_ip":"192.0.2.10"}),
                           event_factory(record_id=2,event_id=65001,event_time=NOW.isoformat(),channel="CYBERNEX/Network",provider="Suricata-EVE",event_data={})])
    with Session(engine) as db,db.begin():
        stats=scan_ids(db,now=NOW+timedelta(seconds=1))
        assert stats["created"]==0 and stats["skipped"]==1
