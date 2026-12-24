"""Personal read receipts for notifications derived from stored alerts."""
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AlertNotificationRead(Base):
    __tablename__ = "alert_notification_reads"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", name="fk_notification_user", ondelete="RESTRICT"),
        primary_key=True,
    )
    alert_id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        ForeignKey("detection_alerts.id", name="fk_notification_alert", ondelete="RESTRICT"),
        primary_key=True, index=True,
    )
    read_at: Mapped[datetime] = mapped_column(
        DateTime().with_variant(DATETIME(fsp=6), "mysql"), nullable=False,
    )
