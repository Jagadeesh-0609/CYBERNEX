"""Verify copy-only age inventory, archive creation, integrity and read-only behavior."""
import hashlib
import json
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session

from app import retention as r
from app.api import events as ingest
from app.models import Collector, EventSecondCount, SecurityEvent
from app.models.alert import AlertActivity, DetectionAlert
from app.scripts import retention as cli

NOW = datetime(2026, 12, 24, 7, 0, tzinfo=timezone.utc)
CUTOFF = NOW - timedelta(days=90)
URL = "/api/v1/retention/preview"


@pytest.fixture
def lab(soc_api, headers_for, collector_factory, event_factory, monkeypatch):
    client,engine=soc_api
    monkeypatch.setattr(r,"utc_now",lambda:NOW)
    reg,key=collector_factory()
    c=reg["collector"]
    def add(record,event_at,receipt_at,**fields):
        monkeypatch.setattr(ingest,"utc_now",lambda:receipt_at.replace(tzinfo=None))
        p=event_factory(record_id=record,event_time=event_at.isoformat(),**fields)
        response=client.post("/api/v1/events/batch",headers=key,json={"events":[p]})
        assert response.status_code==200,response.text
        assert response.json()["accepted"]==1
        with Session(engine) as db:
            return db.scalar(select(SecurityEvent.id).where(SecurityEvent.record_id==record))
    old1=add(1,CUTOFF-timedelta(days=1),CUTOFF-timedelta(hours=1),
             event_data={"TargetUserName":"archive-fixture","IpAddress":"192.0.2.1","Escaped":"a\n<>&\u0c05"})
    old2=add(2,CUTOFF-timedelta(microseconds=1),CUTOFF-timedelta(microseconds=1))
    recent_receipt=add(3,CUTOFF-timedelta(days=2),CUTOFF)
    event_boundary=add(4,CUTOFF,CUTOFF-timedelta(days=1))
    future=add(5,NOW+timedelta(hours=1),NOW)
    current=add(6,NOW-timedelta(minutes=1),NOW)
    with Session(engine) as db,db.begin():
        db.add(DetectionAlert(rule_id="CNX-003",severity="medium",asset_id=c["asset_id"],
            trigger_id=old1,group_key="a"*64,target="isolated",first_at=CUTOFF.replace(tzinfo=None),
            triggered_at=CUTOFF.replace(tzinfo=None),detected_at=NOW.replace(tzinfo=None),evidence_ids=[old1,old2]))
    return client,engine,headers_for,c,[old1,old2,recent_receipt,event_boundary,future,current],add


def state(engine):
    with Session(engine) as db:
        events=[(x.id,x.fingerprint,x.event_time,x.received_at,x.event_data) for x in db.scalars(select(SecurityEvent).order_by(SecurityEvent.id))]
        counts=list(db.execute(select(EventSecondCount.__table__).order_by(EventSecondCount.bucket_start,EventSecondCount.collector_id)))
        alerts=[(x.id,x.status,x.version,x.trigger_id,x.evidence_ids) for x in db.scalars(select(DetectionAlert))]
        receivers=[(x.id,x.last_seen_at) for x in db.scalars(select(Collector))]
        return events,counts,alerts,receivers,db.scalar(select(func.count()).select_from(AlertActivity))


def test_preview_admin_and_cutoffs(lab):
    client,engine,headers,_,_,_=lab
    baseline=state(engine)
    assert client.get(URL).status_code==401
    for role in ("analyst","viewer"):
        assert client.get(URL,headers=headers(role)).status_code==403
    response=client.get(URL,headers=headers())
    assert response.status_code==200 and response.headers["cache-control"]=="no-store"
    data=response.json()
    assert data["mode"]=="copy_only" and data["days"]==90 and not data["deletion_enabled"]
    assert (data["raw_events"],data["aggregated_events"],data["eligible_events"],data["deferred_recent_receipt"])==(6,6,2,1)
    assert datetime.fromisoformat(data["cutoff_utc"])==CUTOFF
    assert datetime.fromisoformat(data["oldest_event_utc"])==CUTOFF-timedelta(days=2)
    assert datetime.fromisoformat(data["newest_event_utc"])==NOW+timedelta(hours=1)
    assert "archive-fixture" not in response.text
    assert client.get(URL+"?days=1",headers=headers()).json()["eligible_events"]==4
    assert client.get(URL+"?days=3650",headers=headers()).json()["eligible_events"]==0
    assert client.post(URL,headers=headers(),json={}).status_code==405
    assert state(engine)==baseline


@pytest.mark.parametrize("days",["0","-1","3651","1.5","abc"])
def test_preview_bounds(lab,days):
    client,_,headers,_,_,_=lab
    assert client.get(URL+"?days="+days,headers=headers()).status_code==422


def test_empty_preview(soc_api,headers_for,monkeypatch):
    client,_=soc_api
    monkeypatch.setattr(r,"utc_now",lambda:NOW)
    data=client.get(URL,headers=headers_for()).json()
    assert data["raw_events"]==data["aggregated_events"]==data["eligible_events"]==0
    assert data["oldest_event_utc"] is None and data["newest_event_utc"] is None


def test_archive_preserves_records_alerts_and_rollups(lab,tmp_path):
    _,engine,_,c,ids,_=lab
    baseline=state(engine)
    with Session(engine) as db:
        path,manifest=r.export_archive(db,tmp_path,CUTOFF,now=NOW)
        originals=[r.event_row(e,c["asset_id"]) for e in db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(ids[:2])).order_by(SecurityEvent.id))]
    assert manifest==r.verify_archive(path)
    assert manifest.row_count==2 and manifest.eligible_in_scope==2
    assert manifest.first_id==ids[0] and manifest.last_id==ids[1] and manifest.next_after_id is None
    assert manifest.mode=="copy_only"
    with zipfile.ZipFile(path) as z:
        data=z.read(r.EVENTS)
        assert data==b"".join(r.canonical(x) for x in originals)
        assert hashlib.sha256(data).hexdigest()==manifest.events_sha256
        assert "token_hash" not in data.decode() and "api_key" not in data.decode()
    assert state(engine)==baseline
    assert list(tmp_path.iterdir())==[path]
    with Session(engine) as db:
        # Repeated copies produce separately named verified archives, never overwrite.
        second,_=r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    assert second!=path and r.verify_archive(path)==manifest
    assert state(engine)==baseline


def test_batches_and_fixed_watermark(lab,tmp_path):
    _,engine,_,_,ids,add=lab
    with Session(engine) as db:
        path,m=r.export_archive(db,tmp_path,CUTOFF,limit=1,now=NOW)
    assert m.row_count==1 and m.eligible_in_scope==2 and m.next_after_id==ids[0]
    late=add(7,CUTOFF-timedelta(days=2),CUTOFF-timedelta(hours=2))
    assert late>m.through_id
    with Session(engine) as db:
        path2,m2=r.export_archive(db,tmp_path,CUTOFF,limit=1,after_id=m.next_after_id,through_id=m.through_id,now=NOW)
        empty=r.export_archive(db,tmp_path,CUTOFF,after_id=m2.last_id,through_id=m.through_id,now=NOW)
        new,m3=r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    assert m2.first_id==m2.last_id==ids[1] and m2.next_after_id is None and empty is None
    assert m3.row_count==3 and m3.last_id==late
    assert all(r.verify_archive(p) for p in (path,path2,new))
    assert len(list(tmp_path.iterdir()))==3


def test_zero_eligible_leaves_no_destination(lab,tmp_path):
    _,engine,_,_,_,_=lab
    target=tmp_path/"not-created"
    with Session(engine) as db:
        assert r.export_archive(db,target,NOW-timedelta(days=3650),now=NOW) is None
    assert not target.exists()


@pytest.mark.parametrize("change",["payload","count","scope","duplicate","extra","hash","noncanonical","missing"])
def test_tampered_archives_fail(lab,tmp_path,change):
    _,engine,_,_,_,_=lab
    with Session(engine) as db:
        src,_=r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    with zipfile.ZipFile(src) as z:
        payload=z.read(r.EVENTS)
        meta=r.ArchiveManifest.model_validate_json(z.read(r.MANIFEST))
    if change=="payload":
        payload=payload.replace(b"archive-fixture",b"altered-fixture")
    elif change=="count":
        meta=meta.model_copy(update={"row_count":1,"eligible_in_scope":1})
    elif change=="scope":
        rows=payload.splitlines(keepends=True)
        bad=r.ArchiveRow.model_validate_json(rows[0]).model_copy(update={"received_at":NOW})
        payload=r.canonical(bad)+rows[1]
        meta=meta.model_copy(update={"events_bytes":len(payload),"events_sha256":hashlib.sha256(payload).hexdigest()})
    elif change=="hash":
        meta=meta.model_copy(update={"events_sha256":"0"*64})
    elif change=="noncanonical":
        rows=payload.splitlines(keepends=True)
        payload=b" "+rows[0]+rows[1]
        meta=meta.model_copy(update={"events_bytes":len(payload),"events_sha256":hashlib.sha256(payload).hexdigest()})
    target=tmp_path/"tampered.zip"
    with zipfile.ZipFile(target,"w") as z:
        z.writestr(r.MANIFEST,r.canonical(meta))
        if change!="missing":
            z.writestr(r.EVENTS,payload)
        if change=="duplicate":
            with pytest.warns(UserWarning):
                z.writestr(r.EVENTS,payload)
        if change=="extra":
            z.writestr("../outside.txt","unsafe")
    with pytest.raises((ValueError,zipfile.BadZipFile)):
        r.verify_archive(target)
    assert not (tmp_path.parent/"outside.txt").exists()


def test_failed_readback_and_publication_cleanup(lab,tmp_path,monkeypatch):
    _,engine,_,_,_,_=lab
    before=state(engine)
    with monkeypatch.context() as mp:
        def fail(*args): raise ValueError("readback failed")
        mp.setattr(r,"verify_archive",fail)
        with Session(engine) as db,pytest.raises(ValueError):
            r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    assert not list(tmp_path.iterdir())
    with monkeypatch.context() as mp:
        def fail(*args): raise OSError("publication failed")
        mp.setattr(r,"publish",fail)
        with Session(engine) as db,pytest.raises(OSError):
            r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    assert not list(tmp_path.iterdir()) and state(engine)==before


def test_destination_bounds_and_no_overwrite(lab,tmp_path):
    _,engine,_,_,_,_=lab
    repo=tmp_path/"repo";repo.mkdir()
    with pytest.raises(ValueError):
        r.checked_destination(repo/"archives",repo)
    for kwargs in ({"limit":0},{"limit":100001},{"after_id":-1},{"after_id":7,"through_id":2},{"through_id":9999}):
        with Session(engine) as db,pytest.raises(ValueError):
            r.export_archive(db,tmp_path,CUTOFF,now=NOW,**kwargs)
    with Session(engine) as db,pytest.raises(ValueError):
        r.export_archive(db,tmp_path,NOW+timedelta(seconds=1),now=NOW)
    with Session(engine) as db,pytest.raises(ValueError):
        r.export_archive(db,tmp_path,CUTOFF.replace(tzinfo=None),now=NOW)
    a=tmp_path/"source";b=tmp_path/"existing"
    a.write_bytes(b"new");b.write_bytes(b"original")
    with pytest.raises(OSError):
        r.publish(a,b)
    assert b.read_bytes()==b"original"


def test_offline_verifier_and_explicit_copy_confirmation(lab,tmp_path,monkeypatch,capsys):
    _,engine,_,_,_,_=lab
    with Session(engine) as db:
        path,_=r.export_archive(db,tmp_path,CUTOFF,now=NOW)
    def forbidden():
        raise AssertionError("Verifier must not connect to the database")
    monkeypatch.setattr(cli,"get_engine",forbidden)
    assert cli.main(["verify","--archive",str(path)])==0
    output=capsys.readouterr().out
    assert "ARCHIVE INTEGRITY: PASS" in output and "archive-fixture" not in output
    with pytest.raises(SystemExit):
        cli.main(["export","--output-dir",str(tmp_path)])
    assert cli.main(["export","--output-dir",str(tmp_path),"--confirm-copy","--after-id","1"])==1


def test_mysql_query_compiles():
    stmt=r.archive_statement(CUTOFF,1,100,20).compile(dialect=mysql.dialect())
    sql=str(stmt)
    assert "security_events.event_time <" in sql and "security_events.received_at <" in sql
    assert "security_events.id >" in sql and "security_events.id <=" in sql and "LIMIT" in sql
    assert "DELETE " not in sql and "UPDATE " not in sql
