"""Create and backfill exact per-collector second-level event counts."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME, VARCHAR

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if bind.dialect.name in ("mysql", "mariadb"):
        # The source table may have an older or nondefault collation. Use its
        # actual per-column character set/collation to preserve group equality.
        metadata = {row[0]: (row[1], row[2]) for row in bind.execute(sa.text(
            "SELECT COLUMN_NAME, CHARACTER_SET_NAME, COLLATION_NAME "
            "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() "
            "AND TABLE_NAME='security_events' AND COLUMN_NAME IN ('channel','provider')"
        ))}
        channel_type = VARCHAR(100, charset=metadata["channel"][0], collation=metadata["channel"][1])
        provider_type = VARCHAR(255, charset=metadata["provider"][0], collation=metadata["provider"][1])
    else:
        channel_type, provider_type = sa.String(100), sa.String(255)
    counts = op.create_table(
        "event_second_counts",
        sa.Column("bucket_start", sa.DateTime().with_variant(DATETIME(fsp=0), "mysql"),
                  primary_key=True),
        sa.Column("collector_id", sa.Integer(),
                  sa.ForeignKey("collectors.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("channel", channel_type, primary_key=True),
        sa.Column("provider", provider_type, primary_key=True),
        sa.Column("event_id", sa.Integer(), primary_key=True),
        sa.Column("n", sa.BigInteger(), nullable=False),
    )
    raw = sa.table("security_events",
                   sa.column("event_time", sa.DateTime()),
                   sa.column("collector_id", sa.Integer()),
                   sa.column("channel", sa.String(100)),
                   sa.column("provider", sa.String(255)),
                   sa.column("event_id", sa.Integer()))
    if bind.dialect.name in ("mysql", "mariadb"):
        bucket = sa.func.date_format(raw.c.event_time, "%Y-%m-%d %H:%i:%s")
    elif bind.dialect.name == "sqlite":
        # SQLAlchemy stores ISO timestamps with six fractional digits. Slice
        # rather than round (strftime can round microseconds near a boundary).
        bucket = sa.func.substr(raw.c.event_time, 1, 19) + sa.literal(".000000")
    else:
        raise RuntimeError("Unsupported event rollup database dialect")
    # Preserve database collation, group by all identity dimensions. Offline
    # migration requires old and new application writers to be stopped.
    dims = [bucket, raw.c.collector_id, raw.c.channel, raw.c.provider, raw.c.event_id]
    bind.execute(counts.insert().from_select(
        ["bucket_start", "collector_id", "channel", "provider", "event_id", "n"],
        sa.select(*dims, sa.func.count()).group_by(*dims),
    ))
    raw_total = bind.scalar(sa.select(sa.func.count()).select_from(raw))
    count_total = bind.scalar(sa.select(sa.func.coalesce(sa.func.sum(counts.c.n), 0)))
    if raw_total != count_total:
        raise RuntimeError("Event count backfill verification failed")


def downgrade():
    op.drop_table("event_second_counts")
