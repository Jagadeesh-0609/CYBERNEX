"""Administrator-only retention preview; no browser filesystem or purge access."""
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.auth import get_db, require_roles
from app.retention import DEFAULT_DAYS, MAX_DAYS, preview

router = APIRouter(prefix="/api/v1/retention", tags=["Event retention"])
admin_required = require_roles("admin")


@router.get("/preview")
def retention_preview(response: Response, days: int = Query(DEFAULT_DAYS, ge=1, le=MAX_DAYS),
                      user=Depends(admin_required), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return preview(db, days)
