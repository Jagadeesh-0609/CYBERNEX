"""Private, operator-supplied watchlist. No automatic feed downloads."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import UserView, get_db, require_roles
from app.api.users import lock_admin
from app.models import ThreatIndicator, IndicatorAudit, ReputationPolicy, Collector, SecurityEvent, DetectionAlert
from app.file_telemetry import file_filter, validate_fields
from app.models.identity import utc_now
from app.threat_intelligence import normalize, utc_string
from app.reputation import eligible, policy_state, record_audit, reputation_view, revoke_policies

router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["Threat intelligence"])
reader = require_roles("admin","analyst","viewer")
admin_only = require_roles("admin")
Kind = Literal["ip","domain","sha256"]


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
            raise ValueError("Invalid exact IP, domain or SHA-256")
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
        raise HTTPException(422,"Invalid exact IP, domain or SHA-256.")
    result = db.scalar(select(ThreatIndicator).where(ThreatIndicator.kind == kind, ThreatIndicator.value == normalized))
    return dict(kind=kind,value=normalized,indicator=view(result) if result else None,
                reputation=reputation_view(db,result,utc_now()) if result else [])


@router.get("/file-observations")
def files(asset_id:int|None=Query(None,ge=1), limit:int=Query(26,ge=1,le=50),
          offset:int=Query(0,ge=0), user:UserView=Depends(reader), db:Session=Depends(get_db)):
    query = select(SecurityEvent,Collector.asset_id).join(Collector,SecurityEvent.collector_id==Collector.id).where(file_filter())
    if asset_id is not None:
        query = query.where(Collector.asset_id==asset_id)
    rows = db.execute(query.order_by(SecurityEvent.event_time.desc(),SecurityEvent.id.desc()).offset(offset).limit(limit)).all()
    if not rows:
        return []
    linked = {}
    for a in db.scalars(select(DetectionAlert).where(DetectionAlert.rule_id=="CNX-008",
                         DetectionAlert.trigger_id.in_([e.id for e,_ in rows]))):
        linked.setdefault(a.trigger_id,[]).append(a.id)
    result = []
    for e,asset in rows:
        try:
            d = validate_fields(e.event_data)
        except ValueError:
            continue
        result.append(dict(id=e.id,asset_id=asset,collector_id=e.collector_id,computer=e.computer,
                           event_time=utc_string(e.event_time),received_at=utc_string(e.received_at),
                           sha256=d["Sha256"],file_name=d["FileName"],size_bytes=int(d["SizeBytes"]),
                           collection_method=d["CollectionMethod"],alert_ids=linked.get(e.id,[])))
    return result


@router.post("/import")
def import_indicators(batch:ImportBatch, admin:UserView=Depends(admin_only), db:Session=Depends(get_db)):
    """Validate entire batch; skip duplicates rather than silently overwriting provenance."""
    lock_admin(db,admin)
    now = utc_now()
    accepted = duplicates = 0
    seen = set()
    try:
        for row in batch.indicators:
            key = (row.kind,row.value)
            if key in seen or db.scalar(select(ThreatIndicator.id).where(
                    ThreatIndicator.kind == row.kind, ThreatIndicator.value == row.value)) is not None:
                duplicates += 1
                continue
            seen.add(key)
            item=ThreatIndicator(**row.model_dump(), active=True,version=0,created_by=admin.id,
                                updated_by=admin.id,created_at=now,updated_at=now,active_since=now)
            db.add(item)
            db.flush()
            record_audit(db,item.id,admin.id,"created",None,view(item),now)
            accepted += 1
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
    before = view(item)
    now = utc_now()
    values = dict(active=action.active,version=action.version+1,updated_by=admin.id,updated_at=now)
    if action.active:
        values["active_since"] = now
    count = db.execute(update(ThreatIndicator).where(ThreatIndicator.id == indicator_id,
                         ThreatIndicator.version == action.version).values(**values))
    if count.rowcount != 1:
        db.rollback()
        raise HTTPException(409,"Indicator changed. Refresh.")
    db.refresh(item)
    if not action.active:
        revoke_policies(db,item,admin.id,now)
    record_audit(db,item.id,admin.id,"activated" if action.active else "deactivated",before,view(item),now)
    db.commit()
    return view(db.get(ThreatIndicator,indicator_id))


class PolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["virustotal","abuseipdb"]
    enabled: bool = Field(strict=True)
    version: int = Field(strict=True,ge=0,le=2147483646)
    confirm_public: bool = Field(strict=True,default=False)


def get_indicator(db, indicator_id):
    item=db.get(ThreatIndicator,indicator_id)
    if item is None:
        raise HTTPException(404,"Indicator not found.")
    return item


@router.get("/{indicator_id}/reputation")
def reputation(indicator_id:int,user:UserView=Depends(reader),db:Session=Depends(get_db)):
    return reputation_view(db,get_indicator(db,indicator_id),utc_now())


@router.get("/{indicator_id}/audit")
def history(indicator_id:int,limit:int=Query(26,ge=1,le=100),offset:int=Query(0,ge=0),
            user:UserView=Depends(reader),db:Session=Depends(get_db)):
    get_indicator(db,indicator_id)
    entries=db.scalars(select(IndicatorAudit).where(IndicatorAudit.indicator_id==indicator_id)
                       .order_by(IndicatorAudit.id.desc()).offset(offset).limit(limit))
    return [dict(id=e.id,action=e.action,actor_id=e.actor_id,occurred_at=utc_string(e.occurred_at),
                 before=e.before_state,after=e.after_state) for e in entries]


@router.post("/{indicator_id}/reputation")
def change_policy(indicator_id:int,action:PolicyChange,admin:UserView=Depends(admin_only),db:Session=Depends(get_db)):
    lock_admin(db,admin)
    item=db.scalar(select(ThreatIndicator).where(ThreatIndicator.id==indicator_id).with_for_update()
                   .execution_options(populate_existing=True))
    if item is None:
        raise HTTPException(404,"Indicator not found.")
    p=db.scalar(select(ReputationPolicy).where(ReputationPolicy.indicator_id==indicator_id,
                    ReputationPolicy.provider==action.provider).with_for_update()
                    .execution_options(populate_existing=True))
    if (p.version if p else 0)!=action.version or bool(p and p.enabled)==action.enabled:
        raise HTTPException(409,"Policy changed or access unchanged.")
    if action.enabled and (not item.active or not action.confirm_public or
                           not eligible(action.provider,item.kind,item.value)):
        raise HTTPException(422,"Approve only active, eligible, public non-confidential indicators.")
    now=utc_now()
    before=policy_state(p)
    if p is None:
        p=ReputationPolicy(indicator_id=indicator_id,provider=action.provider,enabled=True,
                           version=1,changed_by=admin.id,changed_at=now,next_due=now)
        db.add(p)
    else:
        p.enabled=action.enabled
        p.changed_by=admin.id
        p.changed_at=now
        p.next_due=now if action.enabled else None
        p.version+=1
    record_audit(db,item.id,admin.id,"reputation_approved" if action.enabled else "reputation_revoked",
                 before,policy_state(p),now)
    db.commit()
    return reputation_view(db,item,utc_now())
