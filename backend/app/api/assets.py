from datetime import datetime, timezone
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response
)

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress
)

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import (
    UserView,
    get_db,
    require_roles
)

from app.core.collector_auth import (
    generate_collector_key,
    hash_collector_key,
    get_current_collector
)

from app.models import Asset, Collector
from app.models.identity import utc_now


router = APIRouter(prefix="/api/v1")

admin_required = require_roles("admin")

reader_required = require_roles(
    "admin",
    "analyst",
    "viewer"
)


class AssetCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True
    )

    hostname: str = Field(
        min_length=1,
        max_length=255
    )

    os_family: Literal[
        "windows",
        "linux",
        "network",
        "other"
    ]

    ip_address: IPvAnyAddress | None = None

    description: str | None = Field(
        default=None,
        max_length=255
    )


class AssetView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    os_family: str
    ip_address: str | None
    description: str | None
    is_active: bool
    created_at: datetime


class CollectorCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True
    )

    asset_id: int = Field(gt=0)

    name: str = Field(
        min_length=1,
        max_length=100
    )


class CollectorView(BaseModel):
    id: int
    asset_id: int
    name: str
    is_active: bool
    status: str
    created_at: datetime
    last_seen_at: datetime | None


class CollectorRegistration(BaseModel):
    collector: CollectorView
    api_key: str


def collector_view(
    collector: Collector
) -> CollectorView:

    if not collector.is_active:
        status = "revoked"

    elif collector.last_seen_at is None:
        status = "never_seen"

    elif (
        utc_now() - collector.last_seen_at
    ).total_seconds() <= 120:
        status = "online"

    else:
        status = "stale"

    last_seen = collector.last_seen_at

    return CollectorView(
        id=collector.id,
        asset_id=collector.asset_id,
        name=collector.name,
        is_active=collector.is_active,
        status=status,
        created_at=collector.created_at.replace(
            tzinfo=timezone.utc
        ),
        last_seen_at=(
            last_seen.replace(tzinfo=timezone.utc)
            if last_seen is not None
            else None
        )
    )


@router.post(
    "/assets",
    response_model=AssetView,
    status_code=201,
    tags=["Assets"]
)
def register_asset(
    data: AssetCreate,
    admin: UserView = Depends(admin_required),
    db: Session = Depends(get_db)
):

    asset = Asset(
        hostname=data.hostname,
        os_family=data.os_family,
        ip_address=(
            str(data.ip_address)
            if data.ip_address is not None
            else None
        ),
        description=data.description,
        is_active=True
    )

    db.add(asset)
    db.commit()
    db.refresh(asset)

    return asset


@router.get(
    "/assets",
    response_model=list[AssetView],
    tags=["Assets"]
)
def list_assets(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    user: UserView = Depends(reader_required),
    db: Session = Depends(get_db)
):

    return db.scalars(
        select(Asset)
        .order_by(Asset.id)
        .offset(offset)
        .limit(limit)
    ).all()


@router.post(
    "/collectors",
    response_model=CollectorRegistration,
    status_code=201,
    tags=["Collectors"]
)
def register_collector(
    data: CollectorCreate,
    response: Response,
    admin: UserView = Depends(admin_required),
    db: Session = Depends(get_db)
):

    asset = db.get(Asset, data.asset_id)

    if asset is None or not asset.is_active:
        raise HTTPException(
            status_code=404,
            detail="Active asset not found."
        )

    api_key = generate_collector_key()

    collector = Collector(
        asset_id=asset.id,
        name=data.name,
        token_hash=hash_collector_key(api_key),
        is_active=True
    )

    db.add(collector)

    try:
        db.commit()

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Collector registration conflict."
        )

    db.refresh(collector)

    response.headers["Cache-Control"] = "no-store"

    return CollectorRegistration(
        collector=collector_view(collector),
        api_key=api_key
    )


@router.get(
    "/collectors",
    response_model=list[CollectorView],
    tags=["Collectors"]
)
def list_collectors(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    user: UserView = Depends(reader_required),
    db: Session = Depends(get_db)
):

    collectors = db.scalars(
        select(Collector)
        .order_by(Collector.id)
        .offset(offset)
        .limit(limit)
    ).all()

    return [
        collector_view(item)
        for item in collectors
    ]


@router.post(
    "/collectors/heartbeat",
    response_model=CollectorView,
    tags=["Collectors"]
)
def heartbeat(
    collector: Collector = Depends(
        get_current_collector
    ),
    db: Session = Depends(get_db)
):

    collector.last_seen_at = utc_now()

    db.commit()
    db.refresh(collector)

    return collector_view(collector)


@router.post(
    "/collectors/{collector_id}/revoke",
    response_model=CollectorView,
    tags=["Collectors"]
)
def revoke_collector(
    collector_id: int,
    admin: UserView = Depends(admin_required),
    db: Session = Depends(get_db)
):

    collector = db.get(
        Collector,
        collector_id
    )

    if collector is None:
        raise HTTPException(
            status_code=404,
            detail="Collector not found."
        )

    collector.is_active = False

    db.commit()
    db.refresh(collector)

    return collector_view(collector)