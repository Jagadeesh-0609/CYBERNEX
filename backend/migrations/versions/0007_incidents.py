"""Incident management, alert references, and versioned audit."""
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("incidents",
        sa.Column("id",sa.Integer(),primary_key=True,autoincrement=True),
        sa.Column("title",sa.String(160),nullable=False),
        sa.Column("description",sa.String(2000),nullable=False),
        sa.Column("severity",sa.String(16),nullable=False),
        sa.Column("status",sa.String(24),nullable=False,server_default="open"),
        sa.Column("owner_id",sa.Integer(),sa.ForeignKey("users.id",name="fk_incident_owner",ondelete="RESTRICT"),nullable=False),
        sa.Column("creator_id",sa.Integer(),sa.ForeignKey("users.id",name="fk_incident_creator",ondelete="RESTRICT"),nullable=False),
        sa.Column("version",sa.Integer(),server_default="0",nullable=False),
        sa.Column("created_at",sa.DateTime(),nullable=False),
        sa.Column("updated_at",sa.DateTime(),nullable=False))
    op.create_index("ix_incidents_status","incidents",["status"])
    op.create_index("ix_incidents_owner_id","incidents",["owner_id"])
    op.create_table("incident_alerts",
        sa.Column("incident_id",sa.Integer(),sa.ForeignKey("incidents.id",name="fk_incident_alert_case",ondelete="RESTRICT"),primary_key=True),
        sa.Column("alert_id",sa.BigInteger().with_variant(sa.Integer(),"sqlite"),sa.ForeignKey("detection_alerts.id",name="fk_incident_alert_record",ondelete="RESTRICT"),primary_key=True),
        sa.UniqueConstraint("alert_id",name="uq_incident_alert_record"))
    op.create_index("ix_incident_alerts_incident_id","incident_alerts",["incident_id"])
    op.create_table("incident_activity",
        sa.Column("id",sa.Integer(),primary_key=True,autoincrement=True),
        sa.Column("incident_id",sa.Integer(),sa.ForeignKey("incidents.id",name="fk_incident_activity_case",ondelete="RESTRICT"),nullable=False),
        sa.Column("actor_id",sa.Integer(),sa.ForeignKey("users.id",name="fk_incident_activity_actor",ondelete="RESTRICT"),nullable=False),
        sa.Column("version",sa.Integer(),nullable=False),
        sa.Column("action",sa.String(24),nullable=False),
        sa.Column("note",sa.String(2000),nullable=True),
        sa.Column("before_state",sa.JSON(none_as_null=True),nullable=True),
        sa.Column("after_state",sa.JSON(),nullable=False),
        sa.Column("occurred_at",sa.DateTime(),nullable=False),
        sa.UniqueConstraint("incident_id","version",name="uq_incident_activity_version"))
    op.create_index("ix_incident_activity_incident_id","incident_activity",["incident_id"])

def downgrade():
    op.drop_table("incident_activity")
    op.drop_table("incident_alerts")
    op.drop_table("incidents")
