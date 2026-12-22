"""Alert workflow and per-alert audit history."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("detection_alerts") as b:
        b.add_column(sa.Column("status", sa.String(24), nullable=False, server_default="open"))
        b.add_column(sa.Column("assignee_id", sa.BigInteger(), nullable=True))
        b.add_column(sa.Column("classification", sa.String(24), nullable=True))
        b.add_column(sa.Column("version", sa.Integer(), nullable=False, server_default="0"))
        b.create_index("ix_alert_queue", ["status", "assignee_id", "detected_at"])
    key = sa.BigInteger().with_variant(sa.Integer(), "sqlite")
    op.create_table(
        "alert_activity",
        sa.Column("id", key, primary_key=True, autoincrement=True),
        sa.Column("alert_id", key, sa.ForeignKey("detection_alerts.id",
                  name="fk_activity_alert", ondelete="RESTRICT"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("actor_id", sa.BigInteger(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("note", sa.String(2000), nullable=True),
        sa.Column("before_state", sa.JSON(), nullable=False),
        sa.Column("after_state", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime().with_variant(DATETIME(fsp=6), "mysql"),
                  nullable=False),
        sa.UniqueConstraint("alert_id", "version", name="uq_activity_version"),
    )


def downgrade():
    op.drop_table("alert_activity")
    with op.batch_alter_table("detection_alerts") as b:
        b.drop_index("ix_alert_queue")
        for field in ("version", "classification", "assignee_id", "status"):
            b.drop_column(field)
