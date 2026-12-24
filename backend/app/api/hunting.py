"""Bounded, read-only searches over actual security event records."""
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.events import EventView, reader_required
from app.core.auth import get_db
from app.models import Collector, SecurityEvent as E

router = APIRouter(prefix="/api/v1/events", tags=["Threat hunting"])
MAX_ID = 9223372036854775807
MAX_WINDOW = timedelta(days=30)

# Explicit field groups. Search recorded values only, never arbitrary JSON paths
# or the string representation of the entire JSON object.
GROUPS = {
    "account": ("TargetUserName", "SubjectUserName", "TargetDomainName", "SubjectDomainName"),
    "ip": ("IpAddress", "SourceAddress", "DestAddress", "LocalAddress", "RemoteAddress",
           "src_ip", "dest_ip", "SourceIp", "SourceIPAddress", "ClientAddress"),
    "dns": ("QueryName",),
    "file": ("FileName", "Sha256"),
    "process": ("ProcessName", "NewProcessName", "ParentProcessName", "Image", "OwningProcess"),
    "signature": ("signature",),
}
Scope = Literal["any", "metadata", "account", "ip", "dns", "file", "process", "signature"]


def utc_naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def utc(value):
    return value.replace(tzinfo=timezone.utc)


class HuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    start_utc: AwareDatetime
    end_utc: AwareDatetime
    event_id: int | None = Field(None, ge=0, le=65535)
    asset_id: int | None = Field(None, ge=1, le=MAX_ID)
    collector_id: int | None = Field(None, ge=1, le=MAX_ID)
    channel: str | None = Field(None, min_length=1, max_length=100)
    provider: str | None = Field(None, min_length=1, max_length=255)
    computer: str | None = Field(None, min_length=1, max_length=255)
    level: int | None = Field(None, ge=0, le=255)
    keyword: str | None = Field(None, min_length=1, max_length=255)
    scope: Scope = "any"
    match: Literal["contains", "exact"] = "contains"
    limit: int = Field(25, ge=1, le=100)
    cursor: str | None = Field(None, min_length=1, max_length=512)

    @model_validator(mode="after")
    def valid_range(self):
        try:
            self.start_utc = self.start_utc.astimezone(timezone.utc)
            self.end_utc = self.end_utc.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            raise ValueError("Timestamp outside supported UTC range") from None
        if not timedelta(0) < self.end_utc - self.start_utc <= MAX_WINDOW:
            raise ValueError("Choose a positive time window of at most 30 days")
        return self


class Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(pattern=r"^[0-9a-f]{64}$")
    time: AwareDatetime | None = None
    last_id: int | None = Field(None, ge=1, le=MAX_ID, strict=True)
    through_id: int = Field(ge=0, le=MAX_ID, strict=True)

    @model_validator(mode="after")
    def position(self):
        if (self.time is None) != (self.last_id is None):
            raise ValueError("Incomplete cursor position")
        return self


def query_key(query):
    # A cursor is a position, not a credential. Binding to the search prevents
    # accidental reuse for a different time range or set of filters.
    canonical = json.dumps(query.model_dump(mode="json", exclude={"cursor", "limit"}),
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def decode_cursor(query):
    if query.cursor is None:
        return None
    try:
        raw = base64.b64decode(query.cursor.encode("ascii"), altchars=b"-_", validate=True)
        value = Cursor.model_validate_json(raw)
        if (value.key != query_key(query) or (value.last_id is not None and
                (value.last_id > value.through_id or not query.start_utc <= value.time < query.end_utc))):
            raise ValueError("Cursor does not match search")
        return value
    except (UnicodeError, ValueError, OverflowError, ValidationError):
        raise HTTPException(422, "Invalid search cursor; start a new search.") from None


def encode_cursor(query, event, through_id):
    value = Cursor(key=query_key(query), time=utc(event.event_time) if event else None,
                   last_id=event.id if event else None, through_id=through_id)
    return base64.urlsafe_b64encode(value.model_dump_json().encode()).decode("ascii")


def literal_pattern(value, match):
    # Escape SQL LIKE metacharacters (including the escape character itself).
    # No wildcards or SQL expressions are accepted from the user.
    escaped = value.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return "%" + escaped + "%" if match == "contains" else escaped


def keyword_columns(scope):
    cols = [E.computer, E.channel, E.provider] if scope in ("any", "metadata") else []
    keys = tuple(key for group in GROUPS.values() for key in group) if scope == "any" else GROUPS.get(scope, ())
    return cols + [E.event_data[key].as_string() for key in keys]


def search_statement(query, through_id, cursor=None):
    stmt = (select(E, Collector.asset_id)
            .join(Collector, E.collector_id == Collector.id)
            .where(E.event_time >= utc_naive(query.start_utc),
                   E.event_time < utc_naive(query.end_utc), E.id <= through_id))
    for field, column in (("event_id", E.event_id), ("asset_id", Collector.asset_id),
                          ("collector_id", E.collector_id), ("level", E.level)):
        value = getattr(query, field)
        if value is not None:
            stmt = stmt.where(column == value)
    for field in ("channel", "provider", "computer"):
        value = getattr(query, field)
        if value is not None:
            stmt = stmt.where(func.lower(getattr(E, field)).like(literal_pattern(value, "exact"), escape="!"))
    if query.keyword is not None:
        pattern = literal_pattern(query.keyword, query.match)
        stmt = stmt.where(or_(*(func.lower(column).like(pattern, escape="!")
                               for column in keyword_columns(query.scope))))
    if cursor is not None and cursor.time is not None:
        before = utc_naive(cursor.time)
        stmt = stmt.where(or_(E.event_time < before, and_(E.event_time == before, E.id < cursor.last_id)))
    # The MySQL hint bounds expensive searches where supported; limit and time
    # constraints still apply on SQLite and on servers that ignore the hint.
    return (stmt.prefix_with("/*+ MAX_EXECUTION_TIME(5000) */", dialect="mysql")
            .order_by(E.event_time.desc(), E.id.desc()).limit(query.limit + 1))


class HuntResult(BaseModel):
    start_utc: datetime
    end_utc: datetime
    items: list[EventView]
    page_cursor: str
    next_cursor: str | None


@router.post("/hunt", response_model=HuntResult)
def hunt(query: HuntRequest, response: Response, user=Depends(reader_required), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    cursor = decode_cursor(query)
    through_id = cursor.through_id if cursor else (db.scalar(select(func.max(E.id))) or 0)
    records = db.execute(search_statement(query, through_id, cursor)).all()
    items = [EventView(id=e.id, collector_id=e.collector_id, asset_id=asset_id,
                       event_id=e.event_id, record_id=e.record_id, channel=e.channel,
                       provider=e.provider, computer=e.computer, level=e.level,
                       event_time=utc(e.event_time), received_at=utc(e.received_at),
                       event_data=e.event_data)
             for e, asset_id in records[:query.limit]]
    next_cursor = (encode_cursor(query, records[query.limit - 1][0], through_id)
                   if len(records) > query.limit else None)
    return HuntResult(start_utc=query.start_utc, end_utc=query.end_utc, items=items,
                      page_cursor=query.cursor or encode_cursor(query, None, through_id),
                      next_cursor=next_cursor)
