"""Create monitored assets and collectors."""

from alembic import op
import sqlalchemy as sa


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "assets",

        sa.Column(
            "id",
            sa.Integer(),
            primary_key=True,
            autoincrement=True
        ),

        sa.Column(
            "hostname",
            sa.String(255),
            nullable=False
        ),

        sa.Column(
            "os_family",
            sa.String(30),
            nullable=False
        ),

        sa.Column(
            "ip_address",
            sa.String(45),
            nullable=True
        ),

        sa.Column(
            "description",
            sa.String(255),
            nullable=True
        ),

        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("1")
        ),

        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False
        )
    )

    op.create_table(
        "collectors",

        sa.Column(
            "id",
            sa.Integer(),
            primary_key=True,
            autoincrement=True
        ),

        sa.Column(
            "asset_id",
            sa.Integer(),
            nullable=False
        ),

        sa.Column(
            "name",
            sa.String(100),
            nullable=False
        ),

        sa.Column(
            "token_hash",
            sa.String(64),
            nullable=False
        ),

        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("1")
        ),

        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False
        ),

        sa.Column(
            "last_seen_at",
            sa.DateTime(),
            nullable=True
        ),

        sa.ForeignKeyConstraint(
            ["asset_id"],
            ["assets.id"],
            name="fk_collectors_asset_id",
            ondelete="RESTRICT"
        ),

        sa.UniqueConstraint(
            "asset_id",
            "name",
            name="uq_collectors_asset_name"
        ),

        sa.UniqueConstraint(
            "token_hash",
            name="uq_collectors_token_hash"
        )
    )


def downgrade():
    op.drop_table("collectors")
    op.drop_table("assets")