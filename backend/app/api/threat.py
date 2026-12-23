"""Private, operator-supplied watchlist. No automatic feed downloads."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import UserView, get_db, require_roles
from app.api.users import lock_admin
from app.models import ThreatIndicator
from app.models.identity import utc_now
from app.threat_intelligence import normalize, utc_string

router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["Threat intelligence"])
reader = require_roles("admin","analyst","viewer")
admin_only = require_roles("admin")
Kind = Literal["ip","domain"]


class IndicatorInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    kind: Kind
    value: str = Field(min_length=1, max_length=254)
    source: str = Field(min_length=1, max_length=160)
    confidence: Literal["low","medium","high"]
    note: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def validated(self):
        val = normalize(self.kind,self.value)
        if val is None:
            raise ValueError("Invalid exact IP or domain")
        self.value = val
        return self


class ImportBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicators: list[IndicatorInput] = Field(min_length=1,max_length=100)


class Access(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool = Field(strict=True)
    version: int = Field(strict=True,ge=0,le=2147483646)


def view(i):
    return dict(id=i.id, kind=i.kind, value=i.value, source=i.source,
                confidence=i.confidence, note=i.note, active=i.active, version=i.version,
                created_by=i.created_by, updated_by=i.updated_by, created_at=utc_string(i.created_at),
                updated_at=utc_string(i.updated_at), active_since=utc_string(i.active_since))


@router.get("")
def listing(kind:Kind|None=None, active:bool|None=None, limit:int=Query(26,ge=1,le=100),
            offset:int=Query(0,ge=0), user:UserView=Depends(reader), db:Session=Depends(get_db)):
    query = select(ThreatIndicator)
    if kind is not None:
        query = query.where(ThreatIndicator.kind == kind)
    if active is not None:
        query = query.where(ThreatIndicator.active == active)
    return [view(i) for i in db.scalars(query.order_by(ThreatIndicator.id.desc()).offset(offset).limit(limit))]


@router.get("/lookup")
def lookup(kind:Kind, value:str=Query(min_length=1,max_length=254), user:UserView=Depends(reader), db:Session=Depends(get_db)):
    normalized = normalize(kind,value)
    if not normalized:
        raise HTTPException(422,"Invalid exact IP or domain.")
    result = db.scalar(select(ThreatIndicator).where(ThreatIndicator.kind == kind, ThreatIndicator.value == normalized))
    return dict(kind=kind,value=normalized,indicator=view(result) if result else None)


@router.post("/import")
def import_indicators(batch:ImportBatch, admin:UserView=Depends(admin_only), db:Session=Depends(get_db)):
    """Validate entire batch; skip duplicates rather than silently overwriting provenance."""
    lock_admin(db,admin)
    now = utc_now()
    accepted = duplicates = 0
    seen = set()
    for row in batch.indicators:
        key = (row.kind,row.value)
        if key in seen or db.scalar(select(ThreatIndicator.id).where(
                ThreatIndicator.kind == row.kind, ThreatIndicator.value == row.value)) is not None:
            duplicates += 1
            continue
        seen.add(key)
        db.add(ThreatIndicator(**row.model_dump(), active=True,version=0,created_by=admin.id,
                              updated_by=admin.id,created_at=now,updated_at=now,active_since=now))
        accepted += 1
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"Indicator conflict. Refresh and retry.")
    return dict(accepted=accepted,duplicates=duplicates)


@router.post("/{indicator_id}/access")
def change_access(indicator_id:int, action:Access, admin:UserView=Depends(admin_only), db:Session=Depends(get_db)):
    lock_admin(db,admin)
    item = db.get(ThreatIndicator,indicator_id)
    if item is None:
        raise HTTPException(404,"Indicator not found.")
    if item.version != action.version or item.active == action.active:
        raise HTTPException(409,"Indicator changed or access unchanged.")
    now = utc_now()
    values = dict(active=action.active,version=action.version+1,updated_by=admin.id,updated_at=now)
    if action.active:
        values["active_since"] = now
    count = db.execute(update(ThreatIndicator).where(ThreatIndicator.id == indicator_id,
                         ThreatIndicator.version == action.version).values(**values))
    if count.rowcount != 1:
        db.rollback()
        raise HTTPException(409,"Indicator changed. Refresh.")
    db.commit()
    return view(db.get(ThreatIndicator,indicator_id))
