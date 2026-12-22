from datetime import timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import get_db, require_roles
from app.models.alert import DetectionAlert

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])
reader = require_roles("admin", "analyst", "viewer")


@router.get("")
def list_alerts(
    asset_id: int | None = Query(None, gt=0),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=Depends(reader),
    db: Session = Depends(get_db),
):
    query = select(DetectionAlert)
    if asset_id is not None:
        query = query.where(DetectionAlert.asset_id == asset_id)
    rows = db.scalars(query.order_by(
        DetectionAlert.detected_at.desc(), DetectionAlert.id.desc()
    ).offset(offset).limit(limit))
    return [
        dict(id=a.id, rule_id=a.rule_id, severity=a.severity, asset_id=a.asset_id,
             target=a.target, source_ip=a.source_ip, evidence_ids=a.evidence_ids,
             first_at=a.first_at.replace(tzinfo=timezone.utc),
             triggered_at=a.triggered_at.replace(tzinfo=timezone.utc),
             detected_at=a.detected_at.replace(tzinfo=timezone.utc))
        for a in rows
    ]
