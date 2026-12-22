"""Store CNX-001 alert evidence and timestamps."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    timestamp = sa.DateTime().with_variant(DATETIME(fsp=6), "mysql")
    op.create_table(
        "detection_alerts",
        sa.Column("id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
                  primary_key=True, autoincrement=True),
        sa.Column("rule_id", sa.String(16), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("asset_id", sa.BigInteger(), nullable=False),
        sa.Column("trigger_id", sa.BigInteger(), nullable=False),
        sa.Column("group_key", sa.String(64), nullable=False),
        sa.Column("target", sa.String(1024), nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=True),
        sa.Column("first_at", timestamp, nullable=False),
        sa.Column("triggered_at", timestamp, nullable=False),
        sa.Column("detected_at", timestamp, nullable=False),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.UniqueConstraint("rule_id", "trigger_id", name="uq_alert_rule_trigger"),
    )
    op.create_index("ix_alert_detected_id", "detection_alerts", ["detected_at", "id"])


def downgrade():
    op.drop_table("detection_alerts")
