"""Create security events table."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql


revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "security_events",

        sa.Column(
            "id",
            sa.BigInteger(),
            primary_key=True,
            autoincrement=True
        ),

        sa.Column(
            "collector_id",
            sa.Integer(),
            nullable=False
        ),

        sa.Column(
            "fingerprint",
            sa.String(64),
            nullable=False
        ),

        sa.Column(
            "event_id",
            sa.Integer(),
            nullable=False
        ),

        sa.Column(
            "record_id",
            sa.BigInteger(),
            nullable=False
        ),

        sa.Column(
            "channel",
            sa.String(100),
            nullable=False
        ),

        sa.Column(
            "provider",
            sa.String(255),
            nullable=False
        ),

        sa.Column(
            "computer",
            sa.String(255),
            nullable=False
        ),

        sa.Column(
            "level",
            sa.Integer(),
            nullable=False
        ),

        sa.Column(
            "event_time",
            mysql.DATETIME(fsp=6),
            nullable=False
        ),

        sa.Column(
            "received_at",
            mysql.DATETIME(fsp=6),
            nullable=False
        ),

        sa.Column(
            "event_data",
            sa.JSON(),
            nullable=False
        ),

        sa.ForeignKeyConstraint(
            ["collector_id"],
            ["collectors.id"],
            name="fk_security_events_collector_id",
            ondelete="RESTRICT"
        ),

        sa.UniqueConstraint(
            "collector_id",
            "fingerprint",
            name="uq_security_events_fingerprint"
        )
    )

    op.create_index(
        "ix_security_events_event_id",
        "security_events",
        ["event_id"]
    )

    op.create_index(
        "ix_security_events_event_time",
        "security_events",
        ["event_time"]
    )


def downgrade():
    op.drop_table("security_events")