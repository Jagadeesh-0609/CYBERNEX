"""Authenticated, read-only SOC analytics. Database timestamps are naive UTC."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, case, distinct, extract, func, literal, null, or_, select, union_all
from sqlalchemy.orm import Session

from app.attack import coverage
from app.core.auth import get_db, require_roles
from app.models import Asset, Collector, EventSecondCount as S, SecurityEvent as E
from app.models.alert import AlertActivity as H, DetectionAlert as A

router = APIRouter(prefix="/api/v1/analytics", tags=["Security Analytics"],
                   responses={401: {"description": "Login required"},
                              403: {"description": "Role denied"},
                              503: {"description": "Database unavailable"}})
reader = require_roles("admin", "analyst", "viewer")
admin = require_roles("admin")
AUDIT = "Microsoft-Windows-Security-Auditing"
ACTIVE = ("open", "acknowledged", "investigating")


def clock():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value is not None else None


def count(db, model, *criteria):
    return db.scalar(select(func.count()).select_from(model).where(*criteria))


def grouped(db, column, *criteria):
    return dict(db.execute(select(column, func.count()).where(*criteria).group_by(column)).all())


def period(now, hours):
    return {"from_utc": utc(now - timedelta(hours=hours)), "to_utc": utc(now)}


@router.get("/overview")
def overview(user=Depends(reader), db: Session = Depends(get_db)):
    """Current inventory and outstanding work, plus stored row totals."""
    now = clock()
    online = Collector.last_seen_at.between(now - timedelta(seconds=120), now)
    health = case((Collector.is_active.is_(False), "revoked"),
                  (Collector.last_seen_at.is_(None), "never_seen"),
                  (Collector.last_seen_at > now, "clock_skew"),
                  (online, "online"), else_="stale")
    counts = dict.fromkeys(("online", "stale", "never_seen", "revoked", "clock_skew"), 0)
    counts.update(grouped(db, health))
    monitored = db.scalar(
        select(func.count(distinct(Asset.id))).select_from(Asset)
        .join(Collector, Collector.asset_id == Asset.id)
        .where(Asset.is_active.is_(True), Collector.is_active.is_(True), online)
    )
    total, latest = db.execute(select(func.count(E.id), func.max(E.received_at))).one()
    return dict(as_of_utc=utc(now), stored_events=total, last_received_utc=utc(latest),
                assets=dict(registered=count(db, Asset), active=count(db, Asset, Asset.is_active.is_(True)),
                            monitored=monitored), collectors=counts,
                outstanding=count(db, A, A.status.in_(ACTIVE)),
                critical_outstanding=count(db, A, A.status.in_(ACTIVE), A.severity == "critical"),
                unassigned_outstanding=count(db, A, A.status.in_(ACTIVE), A.assignee_id.is_(None)))


def event_summary_statement(start, now, interval):
    """Use exact full-second counts and raw evidence only for fractional edges."""
    parts = ["year", "month", "day"] + (["hour"] if interval == "hour" else [])
    full_start = start.replace(microsecond=0)
    if start.microsecond:
        full_start += timedelta(seconds=1)
    full_end = now.replace(microsecond=0)
    raw_fields = [extract(part, E.event_time).label("bucket_" + part) for part in parts]
    rollup_fields = [extract(part, S.bucket_start).label("bucket_" + part) for part in parts]
    if full_start >= full_end:
        edges = and_(E.event_time >= start, E.event_time < now)
    else:
        edges = or_(and_(E.event_time >= start, E.event_time < full_start),
                    and_(E.event_time >= full_end, E.event_time < now))
    raw = (select(*raw_fields, E.channel, E.provider, E.event_id, func.count().label("n"))
           .where(edges).group_by(*raw_fields, E.channel, E.provider, E.event_id))
    complete = (select(*rollup_fields, S.channel, S.provider, S.event_id, func.sum(S.n).label("n"))
                .where(S.bucket_start >= full_start, S.bucket_start < full_end)
                .group_by(*rollup_fields, S.channel, S.provider, S.event_id))
    # Read both sources in a single consistent statement, never double count a
    # boundary second. Recover all UTC buckets, channel counts and top events.
    counts = union_all(raw, complete).cte("event_counts")
    bucket = [counts.c["bucket_" + p] for p in parts]
    empty_bucket = [null().label("bucket_" + p) for p in parts]
    n = func.sum(counts.c.n).label("n")
    auth = (counts.c.channel == "Security") & (counts.c.provider == AUDIT)

    timeline = select(
        literal("timeline").label("kind"), *bucket,
        null().label("channel"), null().label("provider"), null().label("event_id"),
        n, func.sum(case((auth & (counts.c.event_id == 4624), counts.c.n), else_=0)).label("ok"),
        func.sum(case((auth & (counts.c.event_id == 4625), counts.c.n), else_=0)).label("failed"),
    ).group_by(*bucket)
    channels = select(
        literal("channel"), *empty_bucket,
        counts.c.channel, null().label("provider"), null().label("event_id"),
        n, null().label("ok"), null().label("failed"),
    ).group_by(counts.c.channel)
    top = (select(
        literal("top").label("kind"), *empty_bucket,
        counts.c.channel, counts.c.provider, counts.c.event_id, n,
        null().label("ok"), null().label("failed"),
    ).group_by(counts.c.channel, counts.c.provider, counts.c.event_id)
           .order_by(n.desc(), counts.c.channel, counts.c.provider, counts.c.event_id)
           .limit(10).subquery("top_events"))
    # SQL, not Python, applies the database's string collation for ties.
    # The outer order preserves the top-event ordering after UNION ALL.
    summary = union_all(timeline, channels, select(top)).subquery("event_summary")
    return select(summary).order_by(summary.c.kind, summary.c.n.desc(),
                                    summary.c.channel, summary.c.provider, summary.c.event_id)


@router.get("/events")
def events(hours: int = Query(24, ge=1, le=720), interval: Literal["hour", "day"] = "hour",
           user=Depends(reader), db: Session = Depends(get_db)):
    """Event-time counts for a rolling window, with UTC calendar buckets."""
    now = clock()
    start = now - timedelta(hours=hours)
    parts = ["year", "month", "day"] + (["hour"] if interval == "hour" else [])
    buckets, by_channel, top_events = {}, {}, []
    for row in db.execute(event_summary_statement(start, now, interval)).mappings():
        if row["kind"] == "timeline":
            stamp = datetime(*(int(row["bucket_" + part]) for part in parts))
            buckets[stamp] = (int(row["n"]), int(row["ok"]), int(row["failed"]))
        elif row["kind"] == "channel":
            by_channel[row["channel"]] = int(row["n"])
        else:
            top_events.append(dict(channel=row["channel"], provider=row["provider"],
                                   event_id=row["event_id"], count=int(row["n"])))
    step = timedelta(hours=1) if interval == "hour" else timedelta(days=1)
    cursor = start.replace(minute=0, second=0, microsecond=0)
    if interval == "day":
        cursor = cursor.replace(hour=0)
    timeline = []
    while cursor < now:
        n, ok, failed = buckets.get(cursor, (0, 0, 0))
        timeline.append(dict(start_utc=utc(max(cursor, start)), end_utc=utc(min(cursor+step, now)),
                             events=n, successful_logons=ok, failed_logons=failed))
        cursor += step
    totals = {k: sum(row[k] for row in timeline)
              for k in ("events", "successful_logons", "failed_logons")}
    return dict(**period(now, hours), interval=interval, totals=totals,
                by_channel=by_channel, timeline=timeline, top_events=top_events)


@router.get("/alerts")
def alerts(hours: int = Query(24, ge=1, le=720), user=Depends(reader), db: Session = Depends(get_db)):
    """Current state of alerts first detected within the selected window."""
    now = clock()
    criteria = (A.detected_at >= now - timedelta(hours=hours), A.detected_at < now)
    severity = dict.fromkeys(("low", "medium", "high", "critical"), 0)
    status = dict.fromkeys((*ACTIVE, "resolved", "closed"), 0)
    severity.update(grouped(db, A.severity, *criteria))
    status.update(grouped(db, A.status, *criteria))
    return dict(**period(now, hours), total=sum(status.values()), by_status=status,
                by_severity=severity, by_rule=grouped(db, A.rule_id, *criteria),
                by_classification=grouped(db, A.classification, *criteria,
                                          A.classification.is_not(None)))


@router.get("/attack")
def attack(hours: int = Query(24, ge=1, le=720), user=Depends(reader), db: Session = Depends(get_db)):
    """Current rule associations applied to alerts first detected in the selected window."""
    now = clock()
    criteria = (A.detected_at >= now - timedelta(hours=hours), A.detected_at < now)
    return dict(**period(now, hours), **coverage(grouped(db, A.rule_id, *criteria)))


@router.get("/response")
def response_metrics(hours: int = Query(24, ge=1, le=720), user=Depends(reader),
                     db: Session = Depends(get_db)):
    """Mean seconds to first acknowledgement and first true-positive resolution."""
    now = clock()
    start = now - timedelta(hours=hours)
    query = (select(A.id, A.detected_at, H.action, func.min(H.occurred_at))
             .join(H, H.alert_id == A.id)
             .where(A.detected_at >= start, A.detected_at < now,
                    H.action.in_(("acknowledge", "resolve")),
                    H.occurred_at >= A.detected_at, H.occurred_at < now)
             .group_by(A.id, A.detected_at, H.action).execution_options(yield_per=500))
    seconds = {"acknowledge": 0.0, "resolve": 0.0}
    samples = dict.fromkeys(seconds, 0)
    for _, detected, action, first in db.execute(query):
        samples[action] += 1
        seconds[action] += (first - detected).total_seconds()

    def average(action):
        n = samples[action]
        return dict(seconds=round(seconds[action]/n, 3) if n else None, samples=n)

    return dict(**period(now, hours), detected=count(db, A, A.detected_at >= start, A.detected_at < now),
                mtta=average("acknowledge"), mttr=average("resolve"))


@router.get("/analysts")
def analysts(hours: int = Query(24, ge=1, le=720), user=Depends(admin), db: Session = Depends(get_db)):
    """Admin-only counts by actor and action, using the action timestamp."""
    now = clock()
    query = (select(H.actor_id, H.action, func.count())
             .where(H.occurred_at >= now - timedelta(hours=hours), H.occurred_at < now)
             .group_by(H.actor_id, H.action).order_by(H.actor_id, H.action))
    actors = {}
    for actor, action, n in db.execute(query):
        actors.setdefault(actor, {})[action] = n
    return dict(**period(now, hours), actors=[dict(actor_id=i, actions=actions,
                total=sum(actions.values())) for i, actions in actors.items()])
