"""Consent, minimal provider check results, and append-only operator history."""
from datetime import datetime
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.orm import Mapped, mapped_column
from app.models.base import Base

TIME = DateTime().with_variant(DATETIME(fsp=6), "mysql")


class IndicatorAudit(Base):
    __tablename__ = "threat_indicator_audit"
    __table_args__ = (Index("ix_ioc_audit_indicator_id", "indicator_id", "id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("threat_indicators.id", ondelete="RESTRICT"))
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    action: Mapped[str] = mapped_column(String(32))
    occurred_at: Mapped[datetime] = mapped_column(TIME)
    before_state: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    after_state: Mapped[dict] = mapped_column(JSON)


class ReputationPolicy(Base):
    __tablename__ = "threat_reputation_policies"
    __table_args__ = (Index("ix_reputation_due", "provider", "enabled", "next_due"),)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("threat_indicators.id", ondelete="RESTRICT"), primary_key=True)
    provider: Mapped[str] = mapped_column(String(20), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean)
    version: Mapped[int] = mapped_column(Integer)
    changed_by: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    changed_at: Mapped[datetime] = mapped_column(TIME)
    next_due: Mapped[datetime | None] = mapped_column(TIME)


class ReputationCheck(Base):
    __tablename__ = "threat_reputation_checks"
    __table_args__ = (
        Index("ix_rep_provider_started", "provider", "started_at"),
        Index("ix_rep_indicator_provider", "indicator_id", "provider", "id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("threat_indicators.id", ondelete="RESTRICT"))
    provider: Mapped[str] = mapped_column(String(20))
    policy_version: Mapped[int] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column(TIME)
    finished_at: Mapped[datetime | None] = mapped_column(TIME)
    status: Mapped[str] = mapped_column(String(24))
    summary: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
