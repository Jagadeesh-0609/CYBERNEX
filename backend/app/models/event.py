from datetime import datetime

from sqlalchemy import (
    BigInteger, DateTime, ForeignKey, Integer,
    JSON, String, UniqueConstraint
)
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base
from app.models.identity import utc_now


class SecurityEvent(Base):
    __tablename__ = "security_events"

    __table_args__ = (
        UniqueConstraint(
            "collector_id",
            "fingerprint",
            name="uq_security_events_fingerprint"
        ),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True
    )

    collector_id: Mapped[int] = mapped_column(
        ForeignKey(
            "collectors.id",
            name="fk_security_events_collector_id",
            ondelete="RESTRICT"
        ),
        nullable=False
    )

    fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )

    event_id: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        index=True
    )

    record_id: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False
    )

    channel: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )

    provider: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    computer: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    level: Mapped[int] = mapped_column(
        Integer,
        nullable=False
    )

    event_time: Mapped[datetime] = mapped_column(
        DateTime().with_variant(
            DATETIME(fsp=6), "mysql"
        ),
        nullable=False,
        index=True
    )

    received_at: Mapped[datetime] = mapped_column(
        DateTime().with_variant(
            DATETIME(fsp=6), "mysql"
        ),
        nullable=False,
        default=utc_now
    )

    event_data: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
        default=dict
    )