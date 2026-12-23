import hashlib
import json

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import UserView, get_db, require_roles
from app.core.collector_auth import get_current_collector
from app.models import Collector, SecurityEvent
from app.models.identity import utc_now
from app.file_telemetry import CHANNEL, PROVIDER, is_file_event, validate_fields


router = APIRouter(
    prefix="/api/v1/events",
    tags=["Security Events"]
)

reader_required = require_roles(
    "admin", "analyst", "viewer"
)

DataKey = Annotated[str, Field(max_length=128)]
DataValue = Annotated[str, Field(max_length=1024)]


class EventCreate(BaseModel):
    event_id: int = Field(ge=0, le=65535)

    record_id: int = Field(
        ge=0,
        le=9223372036854775807
    )

    channel: str = Field(
        min_length=1,
        max_length=100
    )

    provider: str = Field(
        min_length=1,
        max_length=255
    )

    computer: str = Field(
        min_length=1,
        max_length=255
    )

    level: int = Field(ge=0, le=255)

    event_time: AwareDatetime

    event_data: dict[DataKey, DataValue] = Field(
        default_factory=dict,
        max_length=64
    )

    @model_validator(mode="after")
    def file_observation(self):
        if self.channel.casefold() == CHANNEL.casefold() or self.provider.casefold() == PROVIDER.casefold():
            if not is_file_event(self):
                raise ValueError("Invalid reserved file observation identity")
            self.event_data = validate_fields(self.event_data)
        return self


class EventBatch(BaseModel):
    events: list[EventCreate] = Field(
        min_length=1,
        max_length=50
    )


class BatchResult(BaseModel):
    accepted: int
    duplicates: int
    collector_id: int
    received_at: datetime


class EventView(BaseModel):
    id: int
    collector_id: int
    asset_id: int
    event_id: int
    record_id: int
    channel: str
    provider: str
    computer: str
    level: int
    event_time: datetime
    received_at: datetime
    event_data: dict


def make_fingerprint(event: EventCreate) -> str:
    identity = [
        event.computer.lower(),
        event.channel.lower(),
        event.provider.lower(),
        event.record_id,
        event.event_id,
        event.event_time.astimezone(
            timezone.utc
        ).isoformat()
    ]

    encoded = json.dumps(
        identity,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


@router.post(
    "/batch",
    response_model=BatchResult
)
def ingest_events(
    batch: EventBatch,
    authenticated_collector: Collector = Depends(
        get_current_collector
    ),
    db: Session = Depends(get_db)
):
    collector = db.scalar(
        select(Collector)
        .where(
            Collector.id == authenticated_collector.id
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    if collector is None or not collector.is_active:
        raise HTTPException(
            status_code=401,
            detail="Collector is inactive.",
            headers={"WWW-Authenticate": "APIKey"}
        )

    collector_id = collector.id

    fingerprints = [
        make_fingerprint(event)
        for event in batch.events
    ]

    existing = set(
        db.scalars(
            select(SecurityEvent.fingerprint)
            .where(
                SecurityEvent.collector_id == collector_id,
                SecurityEvent.fingerprint.in_(fingerprints)
            )
            .with_for_update()
        ).all()
    )

    accepted = 0
    duplicates = 0
    received_at = utc_now()

    for event, fingerprint in zip(
        batch.events,
        fingerprints
    ):
        if fingerprint in existing:
            duplicates += 1
            continue

        db.add(
            SecurityEvent(
                collector_id=collector_id,
                fingerprint=fingerprint,
                event_id=event.event_id,
                record_id=event.record_id,
                channel=event.channel,
                provider=event.provider,
                computer=event.computer,
                level=event.level,
                event_time=event.event_time.astimezone(
                    timezone.utc
                ).replace(tzinfo=None),
                received_at=received_at,
                event_data=event.event_data
            )
        )

        existing.add(fingerprint)
        accepted += 1

    collector.last_seen_at = received_at

    db.commit()

    return BatchResult(
        accepted=accepted,
        duplicates=duplicates,
        collector_id=collector_id,
        received_at=received_at.replace(
            tzinfo=timezone.utc
        )
    )


@router.get(
    "",
    response_model=list[EventView]
)
def list_events(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    event_id: int | None = None,
    asset_id: int | None = None,
    channel: str | None = None,
    user: UserView = Depends(reader_required),
    db: Session = Depends(get_db)
):
    statement = (
        select(SecurityEvent, Collector.asset_id)
        .join(
            Collector,
            SecurityEvent.collector_id == Collector.id
        )
    )

    if event_id is not None:
        statement = statement.where(
            SecurityEvent.event_id == event_id
        )

    if asset_id is not None:
        statement = statement.where(
            Collector.asset_id == asset_id
        )

    if channel is not None:
        statement = statement.where(
            SecurityEvent.channel == channel
        )

    statement = (
        statement.order_by(
            SecurityEvent.event_time.desc(),
            SecurityEvent.id.desc()
        )
        .offset(offset)
        .limit(limit)
    )

    rows = db.execute(statement).all()

    return [
        EventView(
            id=event.id,
            collector_id=event.collector_id,
            asset_id=registered_asset_id,
            event_id=event.event_id,
            record_id=event.record_id,
            channel=event.channel,
            provider=event.provider,
            computer=event.computer,
            level=event.level,
            event_time=event.event_time.replace(
                tzinfo=timezone.utc
            ),
            received_at=event.received_at.replace(
                tzinfo=timezone.utc
            ),
            event_data=event.event_data
        )

        for event, registered_asset_id in rows
    ]