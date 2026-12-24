"""Read-only, current-cycle alert SLA and escalation queue."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.core.auth import get_db, require_roles
from app.models.alert import AlertActivity as H, DetectionAlert as A

router = APIRouter(prefix="/api/v1/escalations", tags=["Alert escalation and SLA"])
reader = require_roles("admin", "analyst", "viewer")
ACTIVE = ("open", "acknowledged", "investigating")
# Local operational targets in minutes, not a contractual service guarantee.
POLICY = {
    "critical": (15, 240),
    "high": (30, 480),
    "medium": (120, 1440),
    "low": (240, 4320),
}
ACK_WARNING = 5
RESOLUTION_WARNING = 60
POLICY_VERSION = "cnx-local-sla-v1"
QueueState = Literal["overdue", "due_soon", "on_track", "unavailable"]
Severity = Literal["critical", "high", "medium", "low"]


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value is not None else None


def deadline_state(anchor, severity, now, target_index, warning):
    """Compare UTC anchors with bound cutoffs; no dialect-specific date math."""
    overdue = case(*[
        (severity == level, anchor <= now - timedelta(minutes=targets[target_index]))
        for level, targets in POLICY.items()
    ], else_=False)
    soon = case(*[
        (severity == level, anchor <= now + timedelta(minutes=warning-targets[target_index]))
        for level, targets in POLICY.items()
    ], else_=False)
    return case((overdue, "overdue"), (soon, "due_soon"), else_="on_track")


def escalation_rows(now):
    # The last audited reopen (by lifecycle version, not wall-clock ordering)
    # starts the current work cycle. Other actions do not reset SLA clocks.
    reopen = (select(H.occurred_at).where(H.alert_id == A.id, H.action == "reopen",
              H.version <= A.version).order_by(H.version.desc()).limit(1)
              .correlate(A).scalar_subquery())
    base = (select(A.id.label("alert_id"), A.rule_id, A.severity, A.status,
                   A.asset_id, A.assignee_id, A.detected_at,
                   func.coalesce(reopen, A.detected_at).label("cycle_start"))
            .where(A.status.in_(ACTIVE)).cte("sla_base"))
    invalid = or_(base.c.cycle_start.is_(None),
                  base.c.cycle_start < base.c.detected_at,
                  base.c.cycle_start > now,
                  base.c.severity.not_in(tuple(POLICY)))
    ack = case((invalid, "unavailable"),
               (base.c.status != "open", "acknowledged"),
               else_=deadline_state(base.c.cycle_start, base.c.severity, now, 0, ACK_WARNING))
    resolution = case((invalid, "unavailable"),
                       else_=deadline_state(base.c.cycle_start, base.c.severity, now, 1, RESOLUTION_WARNING))
    checks = select(base, ack.label("ack_state"), resolution.label("resolution_state")).cte("sla_checks")
    state = case((checks.c.resolution_state == "unavailable", "unavailable"),
                 (or_(checks.c.ack_state == "overdue", checks.c.resolution_state == "overdue"), "overdue"),
                 (or_(checks.c.ack_state == "due_soon", checks.c.resolution_state == "due_soon"), "due_soon"),
                 else_="on_track")
    return select(checks, state.label("state")).cte("sla_rows")


def summarize(db, rows):
    groups = db.execute(select(rows.c.state, func.count().label("n"),
                    func.sum(case((rows.c.ack_state == "overdue", 1), else_=0)).label("ack"),
                    func.sum(case((rows.c.resolution_state == "overdue", 1), else_=0)).label("resolution"))
                    .group_by(rows.c.state)).all()
    totals = dict.fromkeys(("overdue", "due_soon", "on_track", "unavailable"), 0)
    a = r = 0
    for group in groups:
        totals[group.state] = int(group.n)
        a += int(group.ack)
        r += int(group.resolution)
    return dict(total=sum(totals.values()), by_state=totals, acknowledgement_overdue=a, resolution_overdue=r)


def render(row):
    valid = row.state != "unavailable"
    targets = POLICY.get(row.severity) if valid else None
    return dict(alert_id=row.alert_id, rule_id=row.rule_id, asset_id=row.asset_id,
                severity=row.severity, status=row.status, assignee_id=row.assignee_id,
                detected_at=utc(row.detected_at), cycle_start=utc(row.cycle_start),
                acknowledgement_due=utc(row.cycle_start+timedelta(minutes=targets[0])) if targets else None,
                resolution_due=utc(row.cycle_start+timedelta(minutes=targets[1])) if targets else None,
                acknowledgement_state=row.ack_state, resolution_state=row.resolution_state,
                state=row.state)


@router.get("")
def escalations(response: Response, state: QueueState | None = None, severity: Severity | None = None,
                limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0, le=100000),
                user=Depends(reader), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    now = utc_now()
    rows = escalation_rows(now)
    query = select(rows)
    if state is not None:
        query = query.where(rows.c.state == state)
    if severity is not None:
        query = query.where(rows.c.severity == severity)
    # Escalated first, then warning, invalid clocks/data, and healthy work.
    priority = case((rows.c.state == "overdue", 0), (rows.c.state == "due_soon", 1),
                    (rows.c.state == "unavailable", 2), else_=3)
    severity_rank = case(*[(rows.c.severity == level, i) for i, level in enumerate(POLICY)], else_=4)
    found = db.execute(query.order_by(priority, severity_rank, rows.c.cycle_start, rows.c.alert_id)
                       .offset(offset).limit(limit+1)).all()
    return dict(as_of_utc=utc(now), policy_version=POLICY_VERSION,
                policy=[dict(severity=k, acknowledgement_minutes=v[0], resolution_minutes=v[1]) for k,v in POLICY.items()],
                warning_minutes=dict(acknowledgement=ACK_WARNING, resolution=RESOLUTION_WARNING),
                summary=summarize(db, rows), items=[render(x) for x in found[:limit]],
                has_more=len(found)>limit)
