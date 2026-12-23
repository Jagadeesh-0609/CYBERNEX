from datetime import datetime

from sqlalchemy import (
    BigInteger, DateTime, ForeignKey, Integer,
    JSON, String, UniqueConstraint, Index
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
        Index("ix_security_events_analytics", "event_time", "channel", "provider", "event_id"),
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

class EventSecondCount(Base):
    """Derived counts; raw SecurityEvent rows remain the authoritative evidence."""
    __tablename__ = "event_second_counts"

    bucket_start: Mapped[datetime] = mapped_column(
        DateTime().with_variant(DATETIME(fsp=0), "mysql"), primary_key=True
    )
    collector_id: Mapped[int] = mapped_column(
        ForeignKey("collectors.id", ondelete="RESTRICT"), primary_key=True
    )
    channel: Mapped[str] = mapped_column(String(100), primary_key=True)
    provider: Mapped[str] = mapped_column(String(255), primary_key=True)
    event_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    n: Mapped[int] = mapped_column(BigInteger, nullable=False)
