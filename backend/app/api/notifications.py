"""Read-only alert feed and authenticated personal notification read receipts."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, func, select
from sqlalchemy.dialects.mysql import insert as mysql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.core.auth import UserView, get_db, require_roles
from app.models.alert import DetectionAlert
from app.models.notification import AlertNotificationRead

router = APIRouter(prefix="/api/v1/notifications", tags=["Alert notifications"])
reader = require_roles("admin", "analyst", "viewer")
WINDOW_DAYS = 7
MAX_ALERT_ID = 9223372036854775807


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt is not None else None


def notification_query(user_id, now, unread_only=False):
    a, r = DetectionAlert, AlertNotificationRead
    query = (
        select(a.id, a.rule_id, a.severity, a.status, a.asset_id, a.detected_at, r.read_at)
        .select_from(a)
        .outerjoin(r, and_(r.alert_id == a.id, r.user_id == user_id))
        .where(a.detected_at >= now - timedelta(days=WINDOW_DAYS),
               a.detected_at <= now)
    )
    return query.where(r.user_id.is_(None)) if unread_only else query


def unread_count(db, user_id, now):
    query = notification_query(user_id, now, unread_only=True)
    return db.scalar(query.with_only_columns(func.count(DetectionAlert.id))) or 0


@router.get("/unread-count")
def count_notifications(response: Response, user: UserView = Depends(reader),
                        db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return {"unread_count": unread_count(db, user.id, utc_now()), "window_days": WINDOW_DAYS}


@router.get("")
def list_notifications(response: Response, unread_only: bool = False,
                       limit: int = Query(25, ge=1, le=100),
                       offset: int = Query(0, ge=0, le=100000),
                       user: UserView = Depends(reader), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    now = utc_now()
    query = notification_query(user.id, now, unread_only)
    records = db.execute(query.order_by(DetectionAlert.detected_at.desc(),
                                        DetectionAlert.id.desc()).offset(offset).limit(limit + 1)).all()
    return {
        "unread_count": unread_count(db, user.id, now),
        "window_days": WINDOW_DAYS,
        "has_more": len(records) > limit,
        "items": [dict(alert_id=x.id, rule_id=x.rule_id, severity=x.severity,
                       status=x.status, asset_id=x.asset_id, detected_at=utc(x.detected_at),
                       read_at=utc(x.read_at)) for x in records[:limit]],
    }


class ReadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


def read_statement(dialect, user_id, alert_id, now):
    values = dict(user_id=user_id, alert_id=alert_id, read_at=now)
    table = AlertNotificationRead.__table__
    if dialect in ("mysql", "mariadb"):
        # First receipt timestamp is preserved even under simultaneous retries.
        return mysql_insert(table).values(**values).on_duplicate_key_update(read_at=table.c.read_at)
    if dialect == "sqlite":
        return sqlite_insert(table).values(**values).on_conflict_do_nothing(
            index_elements=["user_id", "alert_id"])
    raise RuntimeError("Unsupported notification database dialect")


@router.post("/{alert_id}/read")
def mark_notification_read(alert_id: int, request: ReadRequest, response: Response,
                           user: UserView = Depends(reader), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    if not 1 <= alert_id <= MAX_ALERT_ID:
        raise HTTPException(404, "Notification not found.")
    now = utc_now()
    exists = db.scalar(select(DetectionAlert.id).where(
        DetectionAlert.id == alert_id,
        DetectionAlert.detected_at >= now - timedelta(days=WINDOW_DAYS),
        DetectionAlert.detected_at <= now,
    ))
    if exists is None:
        raise HTTPException(404, "Notification not found.")
    try:
        db.execute(read_statement(db.get_bind().dialect.name, user.id, alert_id, now))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"alert_id": alert_id, "read": True}
