"""Transactional exact rollups, migration backfill and read boundaries."""
from datetime import datetime, timedelta
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select, inspect
from sqlalchemy.dialects import mysql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api import analytics, events
from app.event_rollup import count_rows, upsert_statement
from app.models import EventSecondCount as S, SecurityEvent as E

NOW = datetime(2026, 1, 2, 12, 30, 12, 345678)


def event(cid, n, stamp=NOW, channel="Security", provider=analytics.AUDIT, code=4625):
    return E(collector_id=cid, event_id=code, record_id=n, fingerprint=f"{n:064x}",
             level=0, computer="test", event_time=stamp, received_at=NOW,
             channel=channel, provider=provider, event_data={"secret": "not aggregated"})


def all_counts(db):
    return {(r.bucket_start, r.collector_id, r.channel, r.provider, r.event_id): r.n
            for r in db.scalars(select(S))}


def test_transactional_orm_rollup(soc_api, collector_factory):
    _, engine = soc_api
    cid1 = collector_factory()[0]["collector"]["id"]
    cid2 = collector_factory()[0]["collector"]["id"]
    with Session(engine) as db, db.begin():
        db.add_all([event(cid1, 1), event(cid1, 2), event(cid2, 1),
                    event(cid1, 3, NOW+timedelta(seconds=1)), event(cid1, 4, code=4624)])
    bucket = NOW.replace(microsecond=0)
    expected = {(bucket,cid1,"Security",analytics.AUDIT,4625): 2,
                (bucket,cid2,"Security",analytics.AUDIT,4625): 1,
                (bucket+timedelta(seconds=1),cid1,"Security",analytics.AUDIT,4625): 1,
                (bucket,cid1,"Security",analytics.AUDIT,4624): 1}
    with Session(engine) as db:
        assert all_counts(db) == expected
        db.add(event(cid1, 5))
        db.flush()
        assert sum(all_counts(db).values()) == 6
        db.rollback()
        assert all_counts(db) == expected
        db.add(event(cid1, 1))  # duplicate raw fingerprint, upsert already staged
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
        assert all_counts(db) == expected
        assert db.scalar(select(func.count()).select_from(E)) == 5


@pytest.mark.parametrize("mutation", ["update", "delete"])
def test_append_only(soc_api, collector_factory, mutation):
    _, engine = soc_api
    cid = collector_factory()[0]["collector"]["id"]
    with Session(engine) as db, db.begin():
        db.add(event(cid, 1))
    with Session(engine) as db:
        row = db.scalar(select(E))
        if mutation == "update":
            row.event_id = 999
        else:
            db.delete(row)
        with pytest.raises(ValueError, match="append-only"):
            db.flush()
        db.rollback()
        assert db.scalar(select(func.sum(S.n))) == 1
        assert db.scalar(select(E.event_id)) == 4625


def test_api_duplicate_and_retry(soc_api, collector_factory, event_factory, monkeypatch):
    client, engine = soc_api
    _, headers = collector_factory()
    original_commit = Session.commit
    attempts = []
    from pymysql.err import OperationalError as MySQLError
    from sqlalchemy.exc import OperationalError

    def commit(db):
        db.flush()
        attempts.append(1)
        if len(attempts) == 1:
            raise OperationalError("synthetic", {}, MySQLError(1213, "synthetic"))
        return original_commit(db)

    retry = events.retryable_mysql_error
    monkeypatch.setattr(events, "retryable_mysql_error", lambda _, exc: retry("mysql", exc))
    monkeypatch.setattr(events.time, "sleep", lambda _: None)
    monkeypatch.setattr(Session, "commit", commit)
    batch = {"events": [event_factory(1), event_factory(1), event_factory(2)]}
    first = client.post("/api/v1/events/batch", headers=headers, json=batch)
    assert first.status_code == 200 and first.json()["accepted"] == 2
    assert len(attempts) == 2
    replay = client.post("/api/v1/events/batch", headers=headers, json=batch)
    assert replay.status_code == 200 and replay.json()["duplicates"] == 3
    with Session(engine) as db:
        assert db.scalar(select(func.sum(S.n))) == 2
        assert db.scalar(select(func.count()).select_from(E)) == 2


@pytest.mark.parametrize("interval", ["hour", "day"])
def test_exact_full_and_partial_seconds(soc_api, collector_factory, headers_for, monkeypatch, interval):
    client, engine = soc_api
    cid = collector_factory()[0]["collector"]["id"]
    start = NOW - timedelta(hours=1)
    times = [start-timedelta(microseconds=1), start, start+timedelta(microseconds=1),
             start.replace(microsecond=999999), start.replace(microsecond=0)+timedelta(seconds=1),
             NOW.replace(microsecond=0)-timedelta(microseconds=1),
             NOW.replace(microsecond=0), NOW-timedelta(microseconds=1),
             NOW, NOW+timedelta(microseconds=1)]
    with Session(engine) as db, db.begin():
        db.add_all(event(cid, i+1, stamp) for i, stamp in enumerate(times))
    monkeypatch.setattr(analytics, "clock", lambda: NOW)
    result = client.get("/api/v1/analytics/events", headers=headers_for("viewer"),
                        params={"hours": 1, "interval": interval}).json()
    assert result["totals"] == {"events": 7, "successful_logons": 0, "failed_logons": 7}
    assert result["by_channel"] == {"Security": 7}
    assert result["top_events"][0]["count"] == 7
    assert sum(b["events"] for b in result["timeline"]) == 7


def test_backfill_preserves_exact_counts(soc_api, collector_factory):
    _, engine = soc_api
    cid = collector_factory()[0]["collector"]["id"]
    with Session(engine) as db, db.begin():
        db.add_all([event(cid, 1, NOW.replace(microsecond=999999)),
                    event(cid, 2, NOW.replace(microsecond=1)),
                    event(cid, 3, NOW+timedelta(seconds=1)),
                    event(cid, 4, code=4624)])
    with Session(engine) as db:
        prior = all_counts(db)
    spec = spec_from_file_location("migration_0011", Path(__file__).resolve().parents[1]/
                                  "migrations/versions/0011_event_second_counts.py")
    migration = module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.down_revision == "0010"
    with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
        migration.downgrade()
        assert not inspect(conn).has_table("event_second_counts")
        migration.upgrade()
        assert inspect(conn).has_table("event_second_counts")
    with Session(engine) as db:
        assert all_counts(db) == prior
        assert db.scalar(select(func.count()).select_from(E)) == 4


def test_mysql_and_sqlite_upsert_sql():
    rows = count_rows([event(1, 1), event(1, 2)])
    assert len(rows) == 1 and rows[0]["n"] == 2
    mysql_sql = str(upsert_statement("mysql", rows).compile(dialect=mysql.dialect()))
    sqlite_sql = str(upsert_statement("sqlite", rows).compile(dialect=sqlite.dialect()))
    assert "ON DUPLICATE KEY UPDATE" in mysql_sql
    assert "ON CONFLICT" in sqlite_sql
    assert "event_second_counts.n +" in mysql_sql and "event_second_counts.n +" in sqlite_sql


def test_query_contains_bounded_raw_and_rollup():
    stmt = analytics.event_summary_statement(NOW-timedelta(hours=24), NOW, "hour")
    sql = str(stmt.compile(dialect=mysql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "FROM event_second_counts" in sql
    assert "FROM security_events" in sql
    assert "2026-01-01 12:30:13" in sql
    assert "2026-01-02 12:30:12" in sql
