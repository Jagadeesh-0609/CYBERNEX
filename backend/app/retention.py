"""Read-only retention inventory and verified, local event archive copies."""
import hashlib
import json
import os
import tempfile
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from app.models import Collector, EventSecondCount, SecurityEvent as E

FORMAT = "cybernex-event-archive-v1"
DEFAULT_DAYS = 90
MAX_DAYS = 3650
DEFAULT_LIMIT = 10000
MAX_ROWS = 100000
MAX_ID = 9223372036854775807
MAX_LINE = 1024 * 1024
MAX_DATA = 512 * 1024 * 1024
MAX_MANIFEST = 64 * 1024
BATCH = 500
EVENTS = "events.ndjson"
MANIFEST = "manifest.json"
REPO_ROOT = Path(__file__).resolve().parents[2]


def utc_now():
    return datetime.now(timezone.utc)


def aware(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def naive(value):
    if value.tzinfo is None:
        raise ValueError("Cutoff must include timezone")
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def eligible(cutoff):
    # Both recorded occurrence and ingestion must be old. A newly ingested
    # backdated event must not be considered past the operational target.
    before = naive(cutoff)
    return and_(E.event_time < before, E.received_at < before)


def preview(db: Session, days: int, now=None):
    if not 1 <= days <= MAX_DAYS:
        raise ValueError("Retention age must be 1–3650 days")
    now = aware(now or utc_now())
    cutoff = now - timedelta(days=days)
    before = naive(cutoff)
    row = db.execute(select(
        func.count(E.id),
        func.coalesce(func.sum(case((eligible(cutoff), 1), else_=0)), 0),
        func.coalesce(func.sum(case((and_(E.event_time < before, E.received_at >= before), 1), else_=0)), 0),
        func.min(E.event_time), func.max(E.event_time),
    )).one()
    raw, aged, recent_receipt, oldest, newest = row
    aggregate = db.scalar(select(func.coalesce(func.sum(EventSecondCount.n), 0)))
    return dict(mode="copy_only", days=days, as_of_utc=now, cutoff_utc=cutoff,
                raw_events=int(raw), aggregated_events=int(aggregate), eligible_events=int(aged),
                deferred_recent_receipt=int(recent_receipt),
                oldest_event_utc=aware(oldest) if oldest else None,
                newest_event_utc=aware(newest) if newest else None,
                deletion_enabled=False)


class ArchiveRow(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: int = Field(ge=1, le=MAX_ID)
    asset_id: int = Field(ge=1, le=MAX_ID)
    collector_id: int = Field(ge=1, le=MAX_ID)
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    event_id: int = Field(ge=0, le=65535)
    record_id: int = Field(ge=0, le=MAX_ID)
    channel: str = Field(min_length=1, max_length=100)
    provider: str = Field(min_length=1, max_length=255)
    computer: str = Field(min_length=1, max_length=255)
    level: int = Field(ge=0, le=255)
    event_time: AwareDatetime
    received_at: AwareDatetime
    event_data: dict


class ArchiveManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    format: Literal["cybernex-event-archive-v1"]
    mode: Literal["copy_only"]
    archive_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    created_at_utc: AwareDatetime
    cutoff_utc: AwareDatetime
    after_id: int = Field(ge=0, le=MAX_ID)
    through_id: int = Field(ge=1, le=MAX_ID)
    eligible_in_scope: int = Field(ge=1, le=MAX_ID)
    row_count: int = Field(ge=1, le=MAX_ROWS)
    first_id: int = Field(ge=1, le=MAX_ID)
    last_id: int = Field(ge=1, le=MAX_ID)
    next_after_id: int | None
    events_bytes: int = Field(ge=1, le=MAX_DATA)
    events_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def check_scope(self):
        if not self.after_id < self.first_id <= self.last_id <= self.through_id:
            raise ValueError("Invalid archive ID range")
        if self.cutoff_utc > self.created_at_utc or self.row_count > self.eligible_in_scope:
            raise ValueError("Invalid archive count or cutoff")
        expected = self.last_id if self.row_count < self.eligible_in_scope else None
        if self.next_after_id != expected:
            raise ValueError("Invalid archive continuation")
        return self


def canonical(model):
    return json.dumps(model.model_dump(mode="json"), ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def event_row(event, asset_id):
    return ArchiveRow(id=event.id, asset_id=asset_id, collector_id=event.collector_id,
                      fingerprint=event.fingerprint, event_id=event.event_id, record_id=event.record_id,
                      channel=event.channel, provider=event.provider, computer=event.computer, level=event.level,
                      event_time=aware(event.event_time), received_at=aware(event.received_at), event_data=event.event_data)


def archive_statement(cutoff, after_id, through_id, limit):
    return (select(E, Collector.asset_id).join(Collector, E.collector_id == Collector.id)
            .where(eligible(cutoff), E.id > after_id, E.id <= through_id)
            .order_by(E.id).limit(limit))


def verify_archive(path):
    """Verify an archive locally without extracting files or touching MySQL."""
    with zipfile.ZipFile(path, "r") as z:
        names = z.namelist()
        if sorted(names) != sorted([MANIFEST, EVENTS]):
            raise ValueError("Unexpected archive entries")
        info = z.getinfo(MANIFEST)
        data_info = z.getinfo(EVENTS)
        if not 1 <= info.file_size <= MAX_MANIFEST or not 1 <= data_info.file_size <= MAX_DATA:
            raise ValueError("Archive size outside supported bounds")
        manifest_bytes = z.read(info)
        manifest = ArchiveManifest.model_validate_json(manifest_bytes)
        if canonical(manifest) != manifest_bytes:
            raise ValueError("Noncanonical archive manifest")
        if data_info.file_size != manifest.events_bytes:
            raise ValueError("Archive byte count mismatch")
        digest = hashlib.sha256()
        total = count = 0
        first = None
        last = manifest.after_id
        with z.open(data_info) as stream:
            while line := stream.readline(MAX_LINE+1):
                total += len(line)
                count += 1
                if len(line) > MAX_LINE or not line.endswith(b"\n") or total > MAX_DATA or count > manifest.row_count:
                    raise ValueError("Archive row bounds exceeded")
                row = ArchiveRow.model_validate_json(line)
                # Canonical representation prevents ambiguous encodings/extra
                # fields. Validate chronology and scope, not just the hash.
                if canonical(row) != line:
                    raise ValueError("Noncanonical archive row")
                if (not last < row.id <= manifest.through_id or
                        row.event_time >= manifest.cutoff_utc or row.received_at >= manifest.cutoff_utc):
                    raise ValueError("Archive row outside declared scope")
                first = row.id if first is None else first
                last = row.id
                digest.update(line)
        if (first != manifest.first_id or last != manifest.last_id or count != manifest.row_count
                or total != manifest.events_bytes or digest.hexdigest() != manifest.events_sha256):
            raise ValueError("Archive integrity mismatch")
        return manifest


def checked_destination(directory, repo_root=REPO_ROOT):
    path = Path(directory).expanduser().resolve()
    repo = Path(repo_root).resolve()
    if path == repo or path.is_relative_to(repo):
        raise ValueError("Archive destination must be outside the source repository")
    return path


def publish(temp, final):
    # Windows rename refuses to overwrite; link on POSIX is atomic and refuses
    # an existing target. Both keep publication on the destination filesystem.
    if os.name == "nt":
        os.rename(temp, final)
    else:
        os.link(temp, final)


def export_archive(db: Session, directory, cutoff, *, limit=DEFAULT_LIMIT, after_id=0,
                   through_id=None, now=None, repo_root=REPO_ROOT):
    """Copy eligible evidence, verify the archive, then publish a new file."""
    now = aware(now or utc_now())
    cutoff = aware(cutoff) if cutoff.tzinfo is not None else None
    if cutoff is None or cutoff > now:
        raise ValueError("Cutoff must be timezone-aware and not in the future")
    if not 1 <= limit <= MAX_ROWS or not 0 <= after_id <= MAX_ID:
        raise ValueError("Invalid batch bounds")
    if through_id is not None and not after_id <= through_id <= MAX_ID:
        raise ValueError("Invalid continuation watermark")
    destination = checked_destination(directory, repo_root)
    max_id = int(db.scalar(select(func.max(E.id))) or 0)
    if through_id is None:
        through_id = max_id
    elif through_id > max_id:
        raise ValueError("Continuation watermark exceeds stored ID range")
    if through_id <= after_id:
        return None
    conditions = (eligible(cutoff), E.id > after_id, E.id <= through_id)
    expected = int(db.scalar(select(func.count(E.id)).where(*conditions)))
    if not expected:
        return None
    want = min(expected, limit)
    destination.mkdir(parents=True, exist_ok=True)
    archive_id = uuid.uuid4().hex
    path = destination / ("cnx-events-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + archive_id + ".zip")
    fd, name = tempfile.mkstemp(prefix=".cnx-archive-", suffix=".tmp", dir=destination)
    os.close(fd)
    temp = Path(name)
    try:
        digest = hashlib.sha256()
        first = None
        last = after_id
        count = total = 0
        with zipfile.ZipFile(temp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            with z.open(EVENTS, "w", force_zip64=True) as stream:
                while count < want:
                    records = db.execute(archive_statement(cutoff, last, through_id,
                                             min(BATCH, want-count))).all()
                    if not records:
                        raise ValueError("Archive selection changed; retry in maintenance window")
                    for event, asset_id in records:
                        row = event_row(event, asset_id)
                        line = canonical(row)
                        total += len(line)
                        count += 1
                        if len(line) > MAX_LINE or total > MAX_DATA:
                            raise ValueError("Archive size limit reached; choose a smaller batch")
                        stream.write(line)
                        digest.update(line)
                        first = event.id if first is None else first
                        last = event.id
            manifest = ArchiveManifest(format=FORMAT, mode="copy_only", archive_id=archive_id, created_at_utc=now, cutoff_utc=cutoff,
                        after_id=after_id, through_id=through_id, eligible_in_scope=expected,
                        row_count=count, first_id=first, last_id=last,
                        next_after_id=last if count < expected else None,
                        events_bytes=total, events_sha256=digest.hexdigest())
            z.writestr(MANIFEST, canonical(manifest))
        with temp.open("r+b") as f:
            os.fsync(f.fileno())
        if verify_archive(temp) != manifest:
            raise ValueError("Archive readback mismatch")
        publish(temp, path)
        return path, manifest
    finally:
        temp.unlink(missing_ok=True)
