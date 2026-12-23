"""Verify exact analytics and reversible, additive covering-index migration."""
from collections import Counter
from datetime import datetime, timedelta
import re
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import event, inspect, select, func
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex

from app.api import analytics
from app.models import SecurityEvent


NOW = datetime(2026, 1, 2, 12, 30, 12, 345678)
INDEX = "ix_security_events_analytics"
INDEX_COLUMNS = ["event_time", "channel", "provider", "event_id"]


@pytest.mark.parametrize("interval", ["hour", "day"])
@pytest.mark.parametrize("hours", [1, 24, 720])
def test_exact_aggregation(soc_api, collector_factory, headers_for, monkeypatch, interval, hours):
    client, engine = soc_api
    registration, _ = collector_factory()
    monkeypatch.setattr(analytics, "clock", lambda: NOW)
    cid = registration["collector"]["id"]
    records = []
    start = NOW - timedelta(hours=hours)

    def add(stamp, channel, provider, code, count=1):
        for _ in range(count):
            records.append((stamp, channel, provider, code))

    add(start - timedelta(microseconds=1), "Security", analytics.AUDIT, 4624)
    add(start, "Security", analytics.AUDIT, 4624)
    add(NOW - timedelta(microseconds=1), "Security", analytics.AUDIT, 4625, 3)
    add(NOW, "Security", analytics.AUDIT, 4625)
    add(NOW + timedelta(seconds=1), "Security", analytics.AUDIT, 4624)
    add(NOW-timedelta(minutes=15), "Security", "Other", 4624, 2)
    add(NOW-timedelta(minutes=15), "System", analytics.AUDIT, 4625, 2)
    # Repeated groups across buckets, distinct event identity and equal-count ties.
    for i in range(14):
        add(start + timedelta(minutes=1), "Security", "Provider", 7000+i, 2)
        add(NOW - timedelta(minutes=1), "Security", "Provider", 7000+i, 1)
    for offset in (0, 10, 100, 1000, 2000):
        stamp = NOW - timedelta(minutes=offset, microseconds=1)
        add(stamp, "Network", "Observation", 65000, 3)
    with Session(engine) as db, db.begin():
        for i, (stamp, channel, provider, code) in enumerate(records):
            db.add(SecurityEvent(collector_id=cid, event_id=code, record_id=i+1,
                                  fingerprint=f"{i:064x}", level=1, computer="test-endpoint",
                                  event_time=stamp, received_at=NOW, channel=channel,
                                  provider=provider, event_data={"internal": "must-not-leak"}))

    selected = [r for r in records if start <= r[0] < NOW]
    def bucket(stamp):
        return stamp.replace(hour=0 if interval == "day" else stamp.hour,
                             minute=0, second=0, microsecond=0)
    channels = Counter(r[1] for r in selected)
    groups = Counter(r[1:] for r in selected)
    totals = dict(events=len(selected),
                  successful_logons=groups["Security", analytics.AUDIT, 4624],
                  failed_logons=groups["Security", analytics.AUDIT, 4625])
    top = [dict(channel=c, provider=p, event_id=i, count=n)
           for (c,p,i), n in sorted(groups.items(), key=lambda item: (-item[1], *item[0]))[:10]]
    timeline = []
    step = timedelta(days=1) if interval == "day" else timedelta(hours=1)
    cursor = bucket(start)
    while cursor < NOW:
        matching = [r for r in selected if bucket(r[0]) == cursor]
        timeline.append((max(cursor, start), min(cursor + step, NOW), len(matching),
                         sum(r[1:] == ("Security", analytics.AUDIT, 4624) for r in matching),
                         sum(r[1:] == ("Security", analytics.AUDIT, 4625) for r in matching)))
        cursor += step

    statements = []
    def record(conn, cursor, statement, parameters, context, executemany):
        if "security_events" in statement.lower():
            statements.append(statement)
    headers = headers_for("viewer")
    event.listen(engine, "before_cursor_execute", record)
    try:
        response = client.get("/api/v1/analytics/events", headers=headers,
                              params={"hours": hours, "interval": interval})
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert response.status_code == 200
    assert "must-not-leak" not in response.text
    result = response.json()
    assert result["totals"] == totals
    assert result["by_channel"] == dict(channels)
    assert result["top_events"] == top
    assert [(datetime.fromisoformat(b["start_utc"].replace("Z","+00:00")).replace(tzinfo=None),
             datetime.fromisoformat(b["end_utc"].replace("Z","+00:00")).replace(tzinfo=None),
             b["events"], b["successful_logons"], b["failed_logons"])
            for b in result["timeline"]] == timeline
    assert len(statements) == 1
    assert statements[0].lower().count("from security_events") == 1


@pytest.mark.parametrize("interval", ["hour", "day"])
def test_mysql_compilation(interval):
    sql = str(analytics.event_summary_statement(NOW-timedelta(hours=24), NOW, interval)
              .compile(dialect=mysql.dialect()))
    assert len(re.findall(r"\bFROM\s+security_events(?=\s|$)", sql, flags=re.I)) == 1
    assert "UNION ALL" in sql
    assert "event_data" not in sql
    assert "WITH event_counts AS" in sql
    index = next(i for i in SecurityEvent.__table__.indexes if i.name == INDEX)
    assert [c.name for c in index.columns] == INDEX_COLUMNS
    ddl = str(CreateIndex(index).compile(dialect=mysql.dialect()))
    assert "(event_time, channel, provider, event_id)" in ddl


def test_migration_reversible(soc_api, collector_factory):
    _, engine = soc_api
    reg, _ = collector_factory()
    with Session(engine) as db, db.begin():
        db.add(SecurityEvent(collector_id=reg["collector"]["id"], event_id=123,
                             record_id=1, fingerprint="a"*64, level=0, computer="test",
                             event_time=NOW, received_at=NOW, channel="System",
                             provider="Test", event_data={"x": "y"}))
    spec = spec_from_file_location("migration_0010",
        Path(__file__).resolve().parents[1]/"migrations/versions/0010_event_analytics_index.py")
    migration = module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.revision == "0010" and migration.down_revision == "0009"

    with engine.begin() as conn:
        context = MigrationContext.configure(conn)
        def indexes():
            return {i["name"]: i["column_names"] for i in inspect(conn).get_indexes("security_events")}
        original = indexes()
        assert original[INDEX] == INDEX_COLUMNS
        with Operations.context(context):
            migration.downgrade()
            assert INDEX not in indexes()
            migration.upgrade()
            assert indexes() == original
        assert conn.scalar(select(func.count()).select_from(SecurityEvent)) == 1
        assert conn.execute(select(SecurityEvent.event_data)).scalar_one() == {"x":"y"}
