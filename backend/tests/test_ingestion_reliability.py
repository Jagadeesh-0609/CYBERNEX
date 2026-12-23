"""Transaction retry, snapshot order, authorization and safe benchmark drain."""
import asyncio

import pytest
from pymysql.err import OperationalError as MySQLError
from sqlalchemy import select
from sqlalchemy.dialects import mysql
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.api import events
from app.models import Asset, Collector, SecurityEvent
from app.scripts.benchmark import gather_strict


def database_error(code, invalidated=False):
    return OperationalError("synthetic", {}, MySQLError(code, "synthetic fault"),
                            connection_invalidated=invalidated)


@pytest.mark.parametrize("dialect,code,invalidated,expected", [
    ("mysql", 1213, False, 1213), ("mysql", 1205, False, 1205),
    ("mysql", 1213, True, None), ("mysql", 1062, False, None),
    ("mysql", 2013, False, None), ("sqlite", 1213, False, None),
])
def test_retry_classification(dialect, code, invalidated, expected):
    assert events.retryable_mysql_error(dialect, database_error(code, invalidated)) == expected


@pytest.mark.parametrize("failures,code,expected_status,attempts", [
    (1, 1213, 200, 2), (2, 1205, 200, 3),
    (3, 1213, 503, 3), (1, 2013, 503, 1),
])
def test_transaction_retry(soc_api, collector_factory, event_factory, monkeypatch,
                           failures, code, expected_status, attempts):
    client, engine = soc_api
    reg, headers = collector_factory()
    collector_id = reg["collector"]["id"]
    actual_commit = Session.commit
    tried = []

    def commit(db):
        # Flush rows before injecting failure so rollback must undo both the
        # event insert and heartbeat. No committed data is simulated as lost.
        db.flush()
        tried.append(1)
        if len(tried) <= failures:
            raise database_error(code)
        return actual_commit(db)

    classifier = events.retryable_mysql_error
    monkeypatch.setattr(events, "retryable_mysql_error", lambda _, exc: classifier("mysql", exc))
    monkeypatch.setattr(Session, "commit", commit)
    monkeypatch.setattr(events.time, "sleep", lambda _: None)
    batch = {"events": [event_factory(1), event_factory(1), event_factory(2)]}
    response = client.post("/api/v1/events/batch", headers=headers, json=batch)
    assert response.status_code == expected_status
    assert len(tried) == attempts
    with Session(engine) as db:
        rows = db.scalars(select(SecurityEvent)).all()
        collector = db.get(Collector, collector_id)
        if expected_status == 200:
            assert response.json()["accepted"] == 2
            assert response.json()["duplicates"] == 1
            assert len(rows) == 2
            assert collector.last_seen_at is not None
        else:
            assert not rows
            assert collector.last_seen_at is None


@pytest.mark.parametrize("change", ["collector_revoked", "key_changed", "asset_inactive"])
def test_recheck_after_authentication(soc_api, collector_factory, event_factory, change):
    _, engine = soc_api
    reg, _ = collector_factory()
    with Session(engine) as db:
        collector = db.get(Collector, reg["collector"]["id"])
        with Session(engine) as other:
            fresh = other.get(Collector, collector.id)
            if change == "collector_revoked":
                fresh.is_active = False
            elif change == "key_changed":
                fresh.token_hash = "b" * 64
            else:
                other.get(Asset, fresh.asset_id).is_active = False
            other.commit()
        with pytest.raises(events.HTTPException) as caught:
            events.ingest_events(events.EventBatch(events=[events.EventCreate.model_validate(event_factory())]), collector, db)
        assert caught.value.status_code == 401
        assert db.scalars(select(SecurityEvent)).all() == []


def test_mysql_query_order(soc_api, collector_factory, event_factory, monkeypatch):
    client, _ = soc_api
    _, headers = collector_factory()
    calls = []
    scalar, scalars, rollback = Session.scalar, Session.scalars, Session.rollback

    def record(kind, original):
        def call(db, statement, *args, **kwargs):
            calls.append((kind, str(statement.compile(dialect=mysql.dialect()))))
            return original(db, statement, *args, **kwargs)
        return call

    def record_rollback(db):
        calls.append(("rollback", ""))
        return rollback(db)

    monkeypatch.setattr(Session, "scalar", record("scalar", scalar))
    monkeypatch.setattr(Session, "scalars", record("scalars", scalars))
    monkeypatch.setattr(Session, "rollback", record_rollback)
    assert client.post("/api/v1/events/batch", headers=headers, json={"events":[event_factory()]}).status_code == 200
    lock = next(i for i, (_, sql) in enumerate(calls) if "FOR UPDATE" in sql)
    assert calls[lock-1] == ("rollback", "")
    assert "collectors.id =" in calls[lock][1]
    fingerprint_index = next(i for i, (_, sql) in enumerate(calls) if "security_events.fingerprint" in sql)
    assert fingerprint_index > lock
    assert "FOR UPDATE" not in calls[fingerprint_index][1]


def test_gather_drains_siblings_without_cancellation():
    async def scenario():
        stop = asyncio.Event()
        running = asyncio.Event()
        finished = []

        async def slow():
            running.set()
            await stop.wait()
            await asyncio.sleep(0)
            finished.append("finished")

        async def fail():
            await running.wait()
            raise RuntimeError("synthetic failure")

        with pytest.raises(RuntimeError, match="synthetic failure"):
            await gather_strict([slow(), fail()], stop)
        assert stop.is_set()
        assert finished == ["finished"]

    asyncio.run(scenario())


def test_gather_drains_on_outer_cancel():
    async def scenario():
        stop, started = asyncio.Event(), asyncio.Event()
        finished = []

        async def slow():
            started.set()
            await stop.wait()
            await asyncio.sleep(0)
            finished.append(True)

        task = asyncio.create_task(gather_strict([slow()], stop))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert finished == [True]

    asyncio.run(scenario())
