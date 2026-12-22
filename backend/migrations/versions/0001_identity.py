"""Create identity and role tables."""

from alembic import op
import sqlalchemy as sa


revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    roles = op.create_table(
        "roles",
        sa.Column(
            "id", sa.Integer(),
            primary_key=True,
            autoincrement=True
        ),
        sa.Column(
            "name", sa.String(30),
            nullable=False
        ),
        sa.Column(
            "description", sa.String(255),
            nullable=False
        ),
        sa.UniqueConstraint(
            "name", name="uq_roles_name"
        )
    )

    op.create_table(
        "users",
        sa.Column(
            "id", sa.Integer(),
            primary_key=True,
            autoincrement=True
        ),
        sa.Column(
            "full_name", sa.String(120),
            nullable=False
        ),
        sa.Column(
            "email", sa.String(254),
            nullable=False
        ),
        sa.Column(
            "password_hash", sa.String(255),
            nullable=False
        ),
        sa.Column(
            "role_id", sa.Integer(),
            nullable=False
        ),
        sa.Column(
            "is_active", sa.Boolean(),
            nullable=False,
            server_default=sa.text("1")
        ),
        sa.Column(
            "created_at", sa.DateTime(),
            nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(),
            nullable=False
        ),
        sa.UniqueConstraint(
            "email", name="uq_users_email"
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_users_role_id",
            ondelete="RESTRICT"
        )
    )

    op.create_index(
        "ix_users_role_id",
        "users",
        ["role_id"]
    )

    op.bulk_insert(
        roles,
        [
            {
                "name": "admin",
                "description": "Platform administrator"
            },
            {
                "name": "analyst",
                "description": "SOC security analyst"
            },
            {
                "name": "viewer",
                "description": "Read-only authorized user"
            }
        ]
    )


def downgrade():
    op.drop_index(
        "ix_users_role_id",
        table_name="users"
    )

    op.drop_table("users")
    op.drop_table("roles")