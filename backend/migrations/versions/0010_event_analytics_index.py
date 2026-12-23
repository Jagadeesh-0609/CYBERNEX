"""Cover the event-time analytics window and grouping dimensions."""
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        "ix_security_events_analytics",
        "security_events",
        ["event_time", "channel", "provider", "event_id"],
    )


def downgrade():
    op.drop_index("ix_security_events_analytics", table_name="security_events")
