"""Synthetic benchmark integrity and fail-closed destination tests."""
import asyncio
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.core.auth import get_db
from app.main import app
from app.models import Base, SecurityEvent
from app.scripts.benchmark import (
    BenchmarkFailure, DB_NAME, DB_USER, FIXTURE_HASH, RULES, distribution,
    event, guard_identity, validate_size, workload,
)


def test_fixture_distribution():
    stamp = datetime(2026, 12, 23, tzinfo=timezone.utc)
    rows = [event(i,"BENCHMARK",stamp) for i in range(100)]
    assert [r["event_id"] for r in rows[:12]] == [4625]*5+[4624,4720,4726,4740,1102,65001,65002]
    assert rows[11]["event_data"]["Sha256"] == FIXTURE_HASH
    assert len({r["record_id"] for r in rows}) == len(rows)
    assert all("BENCHMARK" == r["computer"] for r in rows)
    assert rows[12]["event_id"] == 4624


@pytest.mark.parametrize("events,collectors,reads", [(11,1,1),(100,0,1),(250001,1,1),(100,17,1),(100,1,0),(100,1,101)])
def test_bounds(events,collectors,reads):
    with pytest.raises(BenchmarkFailure):
        validate_size(events,collectors,reads)


def test_percentiles():
    assert distribution([100,1,2,3]) == {"samples":4,"min_ms":1,"p50_ms":2.5,"p95_ms":100,"max_ms":100}
    with pytest.raises(BenchmarkFailure):
        distribution([])


@pytest.mark.parametrize("database,user", [
    ("cybernex_db",f"{DB_USER}@localhost"),
    (DB_NAME,"root@localhost"),
    (DB_NAME,f"{DB_USER}@%"),
    (DB_NAME,f"{DB_USER}@remote"),
])
def test_mysql_guard(database,user):
    with pytest.raises(BenchmarkFailure):
        guard_identity(database,user)
    guard_identity(DB_NAME,f"{DB_USER}@localhost")


def test_isolated_end_to_end(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path/'synthetic.db'}",
                           connect_args={"check_same_thread":False})
    monkeypatch.setenv("CYBERNEX_DB_PASSWORD","must-not-connect")
    monkeypatch.setenv("CYBERNEX_JWT_SECRET","original_secret_not_used_in_benchmark")
    before = app.dependency_overrides.get(get_db)
    try:
        Base.metadata.create_all(engine)
        report = asyncio.run(workload(engine, 123, 2, 2, progress=lambda _:None))
        assert report["integrity_pass"]
        assert report["ingestion"]["stored"] == 123
        assert report["ingestion"]["duplicate_replay"] == 100
        assert report["stored_alerts_by_rule"] == dict.fromkeys(RULES,2)
        assert all(r["created"]==0 for r in report["detector_repeat"]["rules"].values())
        assert len(report["read_latency"]) == 11
        assert report["read_latency"]["attack_coverage"]["samples"] == 2
        with Session(engine) as db:
            assert all(r.startswith("BENCHMARK") for r in db.scalars(select(SecurityEvent.computer)))
        assert app.dependency_overrides.get(get_db) is before
        import os
        assert os.environ["CYBERNEX_DB_PASSWORD"] == "must-not-connect"
        assert os.environ["CYBERNEX_JWT_SECRET"] == "original_secret_not_used_in_benchmark"
    finally:
        engine.dispose()
