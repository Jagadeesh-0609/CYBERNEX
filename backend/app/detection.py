"""CNX-001. Replay eligible Windows logon failures in UTC event-time order."""
from bisect import bisect_left, insort
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Collector, SecurityEvent
from app.models.alert import DetectionAlert

RULE = "CNX-001"
PROVIDER = "Microsoft-Windows-Security-Auditing"


def clean(value):
    text = value.strip() if isinstance(value, str) else ""
    return "" if text == "-" else text


def identify(asset_id, data):
    if not isinstance(data, dict):
        return None
    target = clean(data.get("TargetUserName"))
    if not target:
        return None
    domain = clean(data.get("TargetDomainName"))
    address = clean(data.get("IpAddress"))
    if address:
        try:
            parsed = ip_address(address)
            address = str(getattr(parsed, "ipv4_mapped", None) or parsed)
        except ValueError:
            return None
        if len(address) > 45:
            return None
    parts = [asset_id, domain.casefold(), target.casefold(), address]
    key = sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()
    return key, target, address or None


def scan(db: Session, threshold=5, seconds=300, now=None):
    """Single worker. Caller commits. A threshold crossing starts a cooldown."""
    if not 2 <= threshold <= 100 or not 1 <= seconds <= 86400:
        raise ValueError("Threshold must be 2..100 and window 1..86400 seconds")
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    span = timedelta(seconds=seconds)
    previous = defaultdict(list)
    triggers = set()
    for key, at, trigger in db.execute(
        select(DetectionAlert.group_key, DetectionAlert.triggered_at, DetectionAlert.trigger_id)
        .where(DetectionAlert.rule_id == RULE).order_by(DetectionAlert.triggered_at)
    ):
        previous[key].append(at)
        triggers.add(trigger)

    query = (
        select(SecurityEvent, Collector.asset_id)
        .join(Collector, SecurityEvent.collector_id == Collector.id)
        .where(SecurityEvent.event_id == 4625, SecurityEvent.channel == "Security",
               SecurityEvent.provider == PROVIDER, SecurityEvent.event_time <= now)
        .order_by(SecurityEvent.event_time, SecurityEvent.id)
        .execution_options(yield_per=500)
    )
    windows = defaultdict(lambda: deque(maxlen=threshold))
    created = skipped = scanned = 0
    for row, asset_id in db.execute(query):
        scanned += 1
        # MySQL may use a case-insensitive collation.
        if row.channel != "Security" or row.provider != PROVIDER:
            continue
        identity = identify(asset_id, row.event_data)
        if identity is None:
            skipped += 1
            continue
        key, target, address = identity
        window = windows[key]
        at = row.event_time
        while window and at - window[0][0] > span:
            window.popleft()
        # The same record can arrive through multiple collectors on one asset.
        if any(item[2] == row.fingerprint for item in window):
            continue
        window.append((at, row.id, row.fingerprint))
        if len(window) < threshold or row.id in triggers:
            continue
        times = previous[key]
        pos = bisect_left(times, at)
        if ((pos and at - times[pos - 1] <= span) or
                (pos < len(times) and times[pos] - at <= span)):
            continue
        db.add(DetectionAlert(
            rule_id=RULE, severity="medium", asset_id=asset_id,
            trigger_id=row.id, group_key=key, target=target, source_ip=address,
            first_at=window[0][0], triggered_at=at, detected_at=now,
            evidence_ids=[item[1] for item in window],
        ))
        insort(times, at)
        triggers.add(row.id)
        created += 1
    return {"scanned": scanned, "skipped": skipped, "created": created}
