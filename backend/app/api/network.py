"""Authenticated recorded network observations and bounded Suricata alert import."""
import hashlib
import json
from typing import Literal
from datetime import timezone

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alert_origin import address
from app.api.events import EventBatch, EventCreate, BatchResult, ingest_events
from app.core.auth import get_db, require_roles, UserView
from app.core.collector_auth import get_current_collector
from app.models import Collector, SecurityEvent
from app.network_monitor import TCP_CHANNEL, IDS_PROVIDER, IDS_ID, kind_filter, observe, related_alerts

router = APIRouter(prefix="/api/v1/network", tags=["Network monitoring"])
reader = require_roles("admin", "analyst", "viewer")

class EVEAlert(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    timestamp: AwareDatetime
    sensor: str = Field(min_length=1, max_length=255)
    src_ip: str = Field(max_length=80)
    dest_ip: str = Field(max_length=80)
    src_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    dest_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    proto: str = Field(min_length=1, max_length=24)
    signature: str = Field(min_length=1, max_length=512)
    signature_id: int = Field(ge=1, le=4294967295, strict=True)
    severity: int = Field(ge=1, le=4, strict=True)
    flow_id: str | None = Field(default=None, max_length=32)

    @field_validator("src_ip","dest_ip")
    @classmethod
    def valid_address(cls, value):
        normalized = address(value)
        if not normalized:
            raise ValueError("Usable IP required")
        return normalized

    @field_validator("flow_id")
    @classmethod
    def valid_flow(cls, value):
        if value is not None and (not value.isascii() or not value.isdecimal()):
            raise ValueError("Invalid flow ID")
        return value

    def event(self):
        ts = self.timestamp.astimezone(timezone.utc)
        data = self.model_dump(exclude={"timestamp","sensor"}, exclude_none=True)
        fields = {k:str(v) for k,v in data.items()}
        identity = json.dumps([self.sensor.lower(),ts.isoformat(),fields],sort_keys=True,separators=(",",":")).encode()
        record = int.from_bytes(hashlib.sha256(identity).digest()[:8],"big") & ((1<<63)-1)
        return EventCreate(event_id=IDS_ID, record_id=record, channel=TCP_CHANNEL,
                           provider=IDS_PROVIDER, computer=self.sensor, level=0,
                           event_time=ts, event_data=fields)

class EVEBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alerts: list[EVEAlert] = Field(min_length=1,max_length=50)

@router.post("/ids/import", response_model=BatchResult)
def import_ids(batch: EVEBatch, collector: Collector=Depends(get_current_collector), db:Session=Depends(get_db)):
    return ingest_events(EventBatch(events=[a.event() for a in batch.alerts]), collector, db)

@router.get("/observations")
def observations(kind:Literal["tcp","firewall","dns","ids"]|None=None,
                 asset_id:int|None=Query(None,ge=1), offset:int=Query(0,ge=0),
                 limit:int=Query(25,ge=1,le=50), user:UserView=Depends(reader), db:Session=Depends(get_db)):
    e = SecurityEvent
    query = select(e,Collector.asset_id).join(Collector,e.collector_id==Collector.id).where(kind_filter(kind))
    if asset_id is not None:
        query = query.where(Collector.asset_id==asset_id)
    query = query.order_by(e.event_time.desc(),e.id.desc()).offset(offset).limit(limit)
    result=[]
    for event, asset in db.execute(query).all():
        item=observe(event,asset)
        item["related_alerts"]=related_alerts(db,item,event)
        result.append(item)
    return result
