"""Incident cases reference existing alerts; alert evidence remains authoritative."""
from datetime import datetime, timezone

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, JSON, String, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(String(2000))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(24), server_default="open", index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", name="fk_incident_owner", ondelete="RESTRICT"), index=True)
    creator_id: Mapped[int] = mapped_column(ForeignKey("users.id", name="fk_incident_creator", ondelete="RESTRICT"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("0"), default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)

class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", name="fk_incident_alert_case", ondelete="RESTRICT"), primary_key=True, index=True)
    alert_id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer,"sqlite"), ForeignKey("detection_alerts.id", name="fk_incident_alert_record", ondelete="RESTRICT"), primary_key=True)
    __table_args__ = (UniqueConstraint("alert_id", name="uq_incident_alert_record"),)

class IncidentActivity(Base):
    __tablename__ = "incident_activity"
    __table_args__ = (UniqueConstraint("incident_id","version", name="uq_incident_activity_version"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", name="fk_incident_activity_case", ondelete="RESTRICT"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id", name="fk_incident_activity_actor", ondelete="RESTRICT"))
    version: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(24))
    note: Mapped[str | None] = mapped_column(String(2000))
    before_state: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    after_state: Mapped[dict] = mapped_column(JSON)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
