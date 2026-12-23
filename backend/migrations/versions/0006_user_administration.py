"""Account administration audit and access-token revocation version."""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("version", sa.Integer(), nullable=False, server_default="0"))
    op.create_table(
        "user_activity",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id", name="fk_user_activity_actor", ondelete="RESTRICT"), nullable=False),
        sa.Column("target_id", sa.Integer(), sa.ForeignKey("users.id", name="fk_user_activity_target", ondelete="RESTRICT"), nullable=False),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("before_state", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("after_state", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_user_activity_target_id", "user_activity", ["target_id"])


def downgrade():
    op.drop_table("user_activity")
    op.drop_column("users", "version")
