"""Personal inbox integrity, authorization, migration and query bounds."""
from datetime import datetime, timedelta
import importlib

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session

from app.api import notifications
from app.models import Base, User
from app.models.alert import DetectionAlert, AlertActivity
from app.models.notification import AlertNotificationRead

NOW = datetime(2026, 12, 24, 6, 0)
URL = "/api/v1/notifications"


@pytest.fixture
def seeded(soc_api, headers_for, monkeypatch):
    client, engine = soc_api
    monkeypatch.setattr(notifications, "utc_now", lambda: NOW)
    def add_alert(stamp, trigger, **fields):
        with Session(engine) as db, db.begin():
            alert = DetectionAlert(**(dict(rule_id="CNX-003", severity="medium", status="open",
                asset_id=1, trigger_id=trigger, group_key="a"*64, target="private-target",
                source_ip="192.0.2.1", first_at=stamp, triggered_at=stamp, detected_at=stamp,
                evidence_ids=[trigger]) | fields))
            db.add(alert)
            db.flush()
            return alert.id
    old = add_alert(NOW-timedelta(days=7,microseconds=1), 1)
    boundary = add_alert(NOW-timedelta(days=7), 2, status="resolved")
    newest = add_alert(NOW-timedelta(minutes=1), 3, severity="critical")
    tied = add_alert(NOW-timedelta(minutes=1), 4)
    future = add_alert(NOW+timedelta(seconds=1), 5)
    return client, engine, headers_for, (old, boundary, newest, tied, future), add_alert


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_inbox_current_scope_and_no_payload(seeded, role):
    client, _, headers, ids, _ = seeded
    result = client.get(URL, headers=headers(role))
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    data = result.json()
    assert data["window_days"] == 7 and data["unread_count"] == 3
    assert [x["alert_id"] for x in data["items"]] == [ids[3], ids[2], ids[1]]
    assert all(x["read_at"] is None for x in data["items"])
    assert all(set(x) == {"alert_id","rule_id","severity","status","asset_id","detected_at","read_at"} for x in data["items"])
    assert data["items"][-1]["status"] == "resolved"
    assert "private-target" not in result.text and "192.0.2.1" not in result.text
    assert client.get(URL+"/unread-count",headers=headers(role)).json() == {"unread_count":3,"window_days":7}


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_read_is_personal_and_not_alert_action(seeded, monkeypatch, role):
    client, engine, headers, ids, _ = seeded
    alert_id=ids[2]
    route=f"{URL}/{alert_id}/read"
    assert client.post(route,headers=headers(role),json={}).json() == {"alert_id":alert_id,"read":True}
    monkeypatch.setattr(notifications,"utc_now",lambda:NOW+timedelta(seconds=4))
    assert client.post(route,headers=headers(role),json={}).status_code==200
    with Session(engine) as db:
        receipts=list(db.scalars(select(AlertNotificationRead)))
        assert len(receipts)==1 and receipts[0].read_at==NOW
        user=db.get(User,receipts[0].user_id)
        assert user.email==role+"@example.com"
        alert=db.get(DetectionAlert,alert_id)
        assert alert.status=="open" and alert.version==0 and alert.assignee_id is None
        assert list(db.scalars(select(AlertActivity)))==[]
    assert client.get(URL+"/unread-count",headers=headers(role)).json()["unread_count"]==2
    other="viewer" if role!="viewer" else "admin"
    assert client.get(URL+"/unread-count",headers=headers(other)).json()["unread_count"]==3
    unread=client.get(URL+"?unread_only=true",headers=headers(role)).json()
    assert alert_id not in [x["alert_id"] for x in unread["items"]]
    listed=client.get(URL,headers=headers(role)).json()["items"]
    assert next(x for x in listed if x["alert_id"]==alert_id)["read_at"].startswith(NOW.isoformat())


def test_pagination_and_new_alert_after_read(seeded):
    client,_,headers,ids,add=seeded
    h=headers()
    first=client.get(URL+"?limit=1",headers=h).json()
    assert first["has_more"] and first["items"][0]["alert_id"]==ids[3]
    assert client.get(URL+"?limit=1&offset=1",headers=h).json()["items"][0]["alert_id"]==ids[2]
    assert not client.get(URL+"?limit=1&offset=2",headers=h).json()["has_more"]
    assert client.post(f"{URL}/{ids[3]}/read",headers=h,json={}).status_code==200
    new=add(NOW,6)
    latest=client.get(URL,headers=h).json()
    assert latest["unread_count"]==3 and latest["items"][0]["alert_id"]==new


def test_access_and_input_guard(seeded):
    client,_,headers,ids,_=seeded
    route=f"{URL}/{ids[3]}/read"
    assert client.get(URL).status_code==401
    assert client.get(URL+"/unread-count").status_code==401
    assert client.post(route,json={}).status_code==401
    h=headers()
    for payload in ({"user_id":2},{"alert_id":99},{"read_at":"2026-12-24"}):
        assert client.post(route,headers=h,json=payload).status_code==422
    for alert_id in (ids[0],ids[4],999999,-1,9223372036854775808):
        assert client.post(f"{URL}/{alert_id}/read",headers=h,json={}).status_code==404
    for query in ("limit=0","limit=101","offset=-1","offset=100001","unread_only=invalid"):
        assert client.get(URL+"?"+query,headers=h).status_code==422


def test_empty_inbox(soc_api, headers_for):
    client,_=soc_api
    data=client.get(URL,headers=headers_for()).json()
    assert data=={"unread_count":0,"window_days":7,"items":[],"has_more":False}


def test_mysql_duplicate_receipt_sql():
    sql=str(notifications.read_statement("mysql",1,2,NOW).compile(dialect=mysql.dialect()))
    assert "ON DUPLICATE KEY UPDATE read_at = alert_notification_reads.read_at" in sql


def test_migration_creates_only_receipts_and_preserves_alerts():
    migration=importlib.import_module("migrations.versions.0012_alert_notification_reads")
    engine=create_engine("sqlite+pysqlite://")
    with engine.begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables
            if t.name!="alert_notification_reads"])
        tables=set(inspect(conn).get_table_names())
        conn.execute(DetectionAlert.__table__.insert().values(
            id=1, rule_id="CNX-003", severity="medium", status="open", asset_id=1,
            trigger_id=1, group_key="b"*64, target="migration fixture", first_at=NOW,
            triggered_at=NOW, detected_at=NOW, evidence_ids=[1]))
        original=[tuple(row) for row in conn.execute(select(DetectionAlert.__table__))]
        with Operations.context(MigrationContext.configure(conn)):
            migration.upgrade()
        assert set(inspect(conn).get_table_names())==tables|{"alert_notification_reads"}
        assert [tuple(row) for row in conn.execute(select(DetectionAlert.__table__))]==original
        assert list(conn.execute(select(AlertNotificationRead.__table__)))==[]
        pk=inspect(conn).get_pk_constraint("alert_notification_reads")
        assert pk["constrained_columns"]==["user_id","alert_id"]
        assert {fk["referred_table"] for fk in inspect(conn).get_foreign_keys("alert_notification_reads")}=={"users","detection_alerts"}
        with Operations.context(MigrationContext.configure(conn)):
            migration.downgrade()
        assert set(inspect(conn).get_table_names())==tables
        assert [tuple(row) for row in conn.execute(select(DetectionAlert.__table__))]==original
    engine.dispose()
