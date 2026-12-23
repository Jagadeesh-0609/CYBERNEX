"""Opt-in reputation checks and audit history; retain pre-migration IOC state."""
from datetime import datetime, timezone
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None
TIME = sa.DateTime().with_variant(DATETIME(fsp=6), "mysql")


def upgrade():
    audit = op.create_table("threat_indicator_audit",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("indicator_id", sa.Integer(), sa.ForeignKey("threat_indicators.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=True),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("occurred_at", TIME, nullable=False),
        sa.Column("before_state", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("after_state", sa.JSON(), nullable=False))
    op.create_index("ix_ioc_audit_indicator_id", "threat_indicator_audit", ["indicator_id","id"])
    op.create_table("threat_reputation_policies",
        sa.Column("indicator_id", sa.Integer(), sa.ForeignKey("threat_indicators.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("provider", sa.String(20), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("changed_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("changed_at", TIME, nullable=False),
        sa.Column("next_due", TIME, nullable=True))
    op.create_index("ix_reputation_due", "threat_reputation_policies", ["provider","enabled","next_due"])
    op.create_table("threat_reputation_checks",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("indicator_id", sa.Integer(), sa.ForeignKey("threat_indicators.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("provider", sa.String(20), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("started_at", TIME, nullable=False),
        sa.Column("finished_at", TIME, nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("summary", sa.JSON(none_as_null=True), nullable=True))
    op.create_index("ix_rep_provider_started", "threat_reputation_checks", ["provider","started_at"])
    op.create_index("ix_rep_indicator_provider", "threat_reputation_checks", ["indicator_id","provider","id"])
    # Existing history before 0009 is unavailable. Record an honest baseline,
    # not reconstructed creation or activation events.
    bind = op.get_bind()
    old = sa.Table("threat_indicators", sa.MetaData(), autoload_with=bind)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for item in bind.execute(sa.select(old)).mappings().all():
        state = dict(item)
        for k, v in state.items():
            if isinstance(v, datetime):
                state[k] = v.replace(tzinfo=timezone.utc).isoformat()
        bind.execute(audit.insert().values(indicator_id=item["id"], actor_id=None, action="migration_baseline",
                                          occurred_at=now, before_state=None, after_state=state))


def downgrade():
    op.drop_table("threat_reputation_checks")
    op.drop_table("threat_reputation_policies")
    op.drop_table("threat_indicator_audit")
