"""Transactional second-level count maintenance for append-only event evidence.

Use ORM insertion (including the authenticated event/IDS ingestion path).
Out-of-band raw SQL or bulk DML on security_events is not a supported write
path; an offline rebuild is required if such a change is made.
"""
from collections import Counter

from sqlalchemy import event
from sqlalchemy.dialects.mysql import insert as mysql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models.event import EventSecondCount, SecurityEvent

KEYS = ("bucket_start", "collector_id", "channel", "provider", "event_id")
TABLE = EventSecondCount.__table__


def count_rows(events):
    counts = Counter(
        (e.event_time.replace(microsecond=0), e.collector_id, e.channel, e.provider, e.event_id)
        for e in events
    )
    # Per-collector keys avoid shared counter contention. Consistent ordering
    # also makes overlapping multi-row updates less prone to lock conflicts.
    return [dict(zip(KEYS, key), n=n) for key, n in sorted(counts.items())]


def upsert_statement(dialect, rows):
    if dialect in ("mysql", "mariadb"):
        stmt = mysql_insert(TABLE).values(rows)
        return stmt.on_duplicate_key_update(n=TABLE.c.n + stmt.inserted.n)
    if dialect == "sqlite":
        stmt = sqlite_insert(TABLE).values(rows)
        return stmt.on_conflict_do_update(
            index_elements=list(KEYS), set_={"n": TABLE.c.n + stmt.excluded.n}
        )
    raise RuntimeError("Unsupported event rollup database dialect")


@event.listens_for(Session, "before_flush")
def maintain_event_counts(session, flush_context, instances):
    # The evidence API never edits or deletes events. Fail closed rather than
    # allow ORM mutation to silently invalidate an exact aggregate.
    if any(isinstance(e, SecurityEvent) for e in session.deleted):
        raise ValueError("Security events are append-only")
    if any(isinstance(e, SecurityEvent) and session.is_modified(e, include_collections=False)
           for e in session.dirty):
        raise ValueError("Security events are append-only")
    fresh = [e for e in session.new if isinstance(e, SecurityEvent)]
    if not fresh:
        return
    rows = count_rows(fresh)
    conn = session.connection()
    # SQL executes within the same transaction as raw inserts; a failed flush
    # or commit rolls back these increments too. No independent commit.
    for offset in range(0, len(rows), 100):
        conn.execute(upsert_statement(conn.dialect.name, rows[offset:offset+100]))
