"""Local IOC watchlist and immutable alert match evidence."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("threat_indicators",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("value", sa.String(253), nullable=False),
        sa.Column("source", sa.String(160), nullable=False),
        sa.Column("confidence", sa.String(12), nullable=False),
        sa.Column("note", sa.String(1000), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", name="fk_threat_creator", ondelete="RESTRICT"), nullable=False),
        sa.Column("updated_by", sa.Integer(), sa.ForeignKey("users.id", name="fk_threat_updater", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime().with_variant(DATETIME(fsp=6), "mysql"), nullable=False),
        sa.Column("updated_at", sa.DateTime().with_variant(DATETIME(fsp=6), "mysql"), nullable=False),
        sa.Column("active_since", sa.DateTime().with_variant(DATETIME(fsp=6), "mysql"), nullable=False),
        sa.UniqueConstraint("kind", "value", name="uq_threat_indicator_value"))
    op.create_table("threat_matches",
        sa.Column("alert_id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
                  sa.ForeignKey("detection_alerts.id", name="fk_threat_match_alert", ondelete="RESTRICT"),
                  primary_key=True),
        sa.Column("indicators", sa.JSON(), nullable=False))


def downgrade():
    op.drop_table("threat_matches")
    op.drop_table("threat_indicators")
