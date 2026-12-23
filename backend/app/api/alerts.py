"""Read alerts, review evidence and record versioned analyst actions."""
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.alert_origin import with_origins
from app.attack import TRIGGERS, rule_context
from app.core.auth import get_db, require_roles
from app.models import Collector, Role, SecurityEvent, User, ThreatMatch
from app.models.alert import AlertActivity, DetectionAlert

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])
reader = require_roles("admin", "analyst", "viewer")
writer = require_roles("admin", "analyst")
Status = Literal["open", "acknowledged", "investigating", "resolved", "closed"]
Severity = Literal["low", "medium", "high", "critical"]
Action = Literal["acknowledge", "assign", "unassign", "investigate", "note",
                 "severity", "resolve", "false_positive", "reopen"]


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    action: Action
    version: int = Field(ge=0, le=2147483646, strict=True)
    assignee_id: int | None = Field(None, gt=0, strict=True)
    severity: Severity | None = None
    note: str | None = Field(None, min_length=1, max_length=2000)

    @model_validator(mode="after")
    def validate_fields(self):
        if (self.action == "assign") != (self.assignee_id is not None):
            raise ValueError("Only assign requires assignee_id")
        if (self.action == "severity") != (self.severity is not None):
            raise ValueError("Only severity requires severity")
        if self.action in {"note", "resolve", "false_positive", "reopen", "severity"} and not self.note:
            raise ValueError("A note is required")
        return self


def utc(dt):
    return dt.replace(tzinfo=timezone.utc)


def state(a):
    return dict(status=a.status, severity=a.severity, assignee_id=a.assignee_id,
                classification=a.classification, version=a.version)


def render(a):
    return dict(id=a.id, rule_id=a.rule_id, asset_id=a.asset_id, target=a.target,
                source_ip=a.source_ip, evidence_ids=a.evidence_ids, first_at=utc(a.first_at),
                triggered_at=utc(a.triggered_at), detected_at=utc(a.detected_at), **state(a))


def lookup(db, alert_id):
    row = db.get(DetectionAlert, alert_id)
    if row is None:
        raise HTTPException(404, "Alert not found.")
    return row


@router.get("")
def list_alerts(asset_id: int | None = Query(None, gt=0), status: Status | None = None,
                severity: Severity | None = None, assignee_id: int | None = Query(None, gt=0),
                rule_id: str | None = Query(None, max_length=16),
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                user=Depends(reader), db: Session = Depends(get_db)):
    query = select(DetectionAlert)
    for column, value in ((DetectionAlert.asset_id, asset_id), (DetectionAlert.status, status),
                          (DetectionAlert.severity, severity), (DetectionAlert.rule_id, rule_id),
                          (DetectionAlert.assignee_id, assignee_id)):
        if value is not None:
            query = query.where(column == value)
    return with_origins(db, db.scalars(query.order_by(
        DetectionAlert.detected_at.desc(), DetectionAlert.id.desc()
    ).offset(offset).limit(limit)), render)


def eligible():
    return (select(User.id, User.full_name, Role.name).join(Role, User.role_id == Role.id)
            .where(User.is_active.is_(True), Role.name.in_(("analyst", "admin"))))


@router.get("/assignees")
def assignees(user=Depends(writer), db: Session = Depends(get_db)):
    return [dict(id=i, full_name=n, role=r) for i, n, r in db.execute(eligible().order_by(User.id))]


@router.get("/{alert_id}")
def detail(alert_id: int, user=Depends(reader), db: Session = Depends(get_db)):
    alert = lookup(db, alert_id)
    result = with_origins(db, [alert], render)[0]
    trigger = None
    if alert.rule_id in TRIGGERS and alert.trigger_id in alert.evidence_ids:
        trigger = db.scalar(select(SecurityEvent).join(Collector, SecurityEvent.collector_id == Collector.id)
                            .where(SecurityEvent.id == alert.trigger_id, Collector.asset_id == alert.asset_id))
    result["attack"] = rule_context(alert.rule_id, trigger)
    if result["rule_id"] == "CNX-008":
        match = db.get(ThreatMatch, alert_id)
        result["intel_matches"] = match.indicators if match else []
    return result


@router.get("/{alert_id}/evidence")
def evidence(alert_id: int, user=Depends(reader), db: Session = Depends(get_db)):
    a = lookup(db, alert_id)
    query = (select(SecurityEvent).join(Collector, SecurityEvent.collector_id == Collector.id)
             .where(SecurityEvent.id.in_(a.evidence_ids), Collector.asset_id == a.asset_id))
    rows = {e.id: dict(id=e.id, event_id=e.event_id, record_id=e.record_id,
                       collector_id=e.collector_id, computer=e.computer, channel=e.channel,
                       provider=e.provider, level=e.level, event_time=utc(e.event_time),
                       received_at=utc(e.received_at), event_data=e.event_data)
            for e in db.scalars(query)}
    return dict(events=[rows[i] for i in a.evidence_ids if i in rows],
                missing_ids=[i for i in a.evidence_ids if i not in rows])


@router.get("/{alert_id}/history")
def history(alert_id: int, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100),
            user=Depends(reader), db: Session = Depends(get_db)):
    lookup(db, alert_id)
    query = (select(AlertActivity).where(AlertActivity.alert_id == alert_id)
             .order_by(AlertActivity.version).offset(offset).limit(limit))
    return [dict(version=x.version, action=x.action, actor_id=x.actor_id, note=x.note,
                 occurred_at=utc(x.occurred_at), before=x.before_state, after=x.after_state)
            for x in db.scalars(query)]


@router.post("/{alert_id}/actions")
def act(alert_id: int, change: Change, user=Depends(writer), db: Session = Depends(get_db)):
    """Use the latest version. Refresh on 409. Admins assign, analysts may claim."""
    a = lookup(db, alert_id)
    if a.version != change.version:
        raise HTTPException(409, "Alert changed. Refresh first.")
    actor = user["id"] if isinstance(user, dict) else user.id
    admin = db.scalar(select(Role.name).join(User, User.role_id == Role.id)
                      .where(User.id == actor, User.is_active.is_(True))) == "admin"
    action = change.action
    before = state(a)
    after = before.copy()
    if not admin and (a.assignee_id not in (None, actor) or
                      (action == "assign" and change.assignee_id != actor)):
        raise HTTPException(403, "Only the owner or an administrator can do this.")
    terminal = a.status in {"closed", "resolved"}
    if terminal != (action == "reopen"):
        raise HTTPException(409, "Invalid action for the current status.")
    if action == "assign":
        if db.execute(eligible().where(User.id == change.assignee_id)).first() is None:
            raise HTTPException(422, "Select an active analyst or administrator.")
        after["assignee_id"] = change.assignee_id
    elif action == "unassign":
        after["assignee_id"] = None
    elif action == "acknowledge" and a.status == "open":
        after.update(status="acknowledged", assignee_id=a.assignee_id or actor)
    elif action == "investigate" and a.status == "acknowledged":
        after.update(status="investigating", assignee_id=a.assignee_id or actor)
    elif action == "severity":
        after["severity"] = change.severity
    elif action in {"resolve", "false_positive"} and a.status == "investigating":
        if not a.assignee_id:
            raise HTTPException(409, "Assign an owner before closing.")
        if action == "resolve":
            after.update(status="resolved", classification="true_positive")
        else:
            after.update(status="closed", classification="false_positive")
    elif action == "reopen":
        after.update(status="open", classification=None, assignee_id=None)
    if after == before and action != "note":
        raise HTTPException(409, "Invalid transition or unchanged value.")
    after["version"] += 1
    snapshot = render(a) | after
    result = db.execute(update(DetectionAlert).where(
        DetectionAlert.id == alert_id, DetectionAlert.version == change.version
    ).values(**after).execution_options(synchronize_session=False))
    if result.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Alert changed. Refresh first.")
    db.add(AlertActivity(alert_id=alert_id, actor_id=actor, action=action,
                         version=after["version"], note=change.note, before_state=before,
                         after_state=after, occurred_at=datetime.now(timezone.utc).replace(tzinfo=None)))
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    return snapshot
