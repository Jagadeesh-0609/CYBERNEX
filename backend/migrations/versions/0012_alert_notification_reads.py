"""Create per-operator alert notification read receipts."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "alert_notification_reads",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey(
            "users.id", name="fk_notification_user", ondelete="RESTRICT"), primary_key=True),
        sa.Column("alert_id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
                  sa.ForeignKey("detection_alerts.id", name="fk_notification_alert",
                                ondelete="RESTRICT"), primary_key=True),
        sa.Column("read_at", sa.DateTime().with_variant(DATETIME(fsp=6), "mysql"), nullable=False),
    )
    op.create_index("ix_alert_notification_reads_alert_id", "alert_notification_reads", ["alert_id"])


def downgrade():
    op.drop_table("alert_notification_reads")
