import hashlib
import secrets

from fastapi import Depends, HTTPException
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import get_db
from app.models import Asset, Collector


collector_key_scheme = APIKeyHeader(
    name="X-CYBERNEX-Collector-Key",
    scheme_name="CollectorKey",
    auto_error=False
)


def generate_collector_key() -> str:
    return "cnx_" + secrets.token_urlsafe(32)


def hash_collector_key(api_key: str) -> str:
    return hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()


def get_current_collector(
    api_key: str | None = Depends(
        collector_key_scheme
    ),
    db: Session = Depends(get_db)
) -> Collector:

    if (
        not api_key
        or len(api_key) != 47
        or not api_key.startswith("cnx_")
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid collector credentials.",
            headers={"WWW-Authenticate": "APIKey"}
        )

    collector = db.scalar(
        select(Collector)
        .join(
            Asset,
            Collector.asset_id == Asset.id
        )
        .where(
            Collector.token_hash
            == hash_collector_key(api_key),
            Collector.is_active.is_(True),
            Asset.is_active.is_(True)
        )
    )

    if collector is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid collector credentials.",
            headers={"WWW-Authenticate": "APIKey"}
        )

    return collector