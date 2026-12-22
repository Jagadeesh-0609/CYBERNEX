"""Correlate network logon failures and a later success on the same asset."""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import PROVIDER, clean, identify
from app.models import Collector, SecurityEvent
from app.models.alert import DetectionAlert

RULE = "CNX-002"


def scan_success(db: Session, threshold=5, seconds=300, now=None):
    """Replay in UTC order. Only the caller commits. Run a single worker."""
    if not 2 <= threshold <= 100 or not 1 <= seconds <= 86400:
        raise ValueError("Threshold must be 2..100 and window 1..86400 seconds")
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    span = timedelta(seconds=seconds)
    triggers = set(db.scalars(
        select(DetectionAlert.trigger_id).where(DetectionAlert.rule_id == RULE)
    ))
    query = (
        select(SecurityEvent, Collector.asset_id)
        .join(Collector, SecurityEvent.collector_id == Collector.id)
        .where(SecurityEvent.event_id.in_((4624, 4625)),
               SecurityEvent.channel == "Security",
               SecurityEvent.provider == PROVIDER,
               SecurityEvent.event_time <= now)
        # A success precedes failures at the same timestamp, avoiding ambiguous order.
        .order_by(SecurityEvent.event_time, SecurityEvent.event_id, SecurityEvent.id)
        .execution_options(yield_per=500)
    )
    pending = defaultdict(lambda: deque(maxlen=threshold))
    stats = dict(scanned=0, skipped=0, created=0)
    for event, asset_id in db.execute(query):
        stats["scanned"] += 1
        data = event.event_data
        identity = identify(asset_id, data)
        kind = clean(data.get("LogonType")) if isinstance(data, dict) else ""
        if (event.channel != "Security" or event.provider != PROVIDER
                or not identity or not identity[2] or kind not in {"3", "10"}):
            stats["skipped"] += 1
            continue
        base, account, address = identity
        ip = ip_address(address)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            stats["skipped"] += 1
            continue
        key = sha256(f"{base}/{kind}".encode()).hexdigest()
        at = event.event_time
        if event.event_id == 4625:
            window = pending[key]
            while window and at - window[0][0] > span:
                window.popleft()
            if not any(x[2] == event.fingerprint for x in window):
                window.append((at, event.id, event.fingerprint))
            continue

        # A success closes the sequence, including a previously alerted success.
        window = pending.pop(key, ())
        if (len(window) < threshold or at - window[0][0] > span
                or event.id in triggers):
            continue
        db.add(DetectionAlert(
            rule_id=RULE, severity="high", asset_id=asset_id, trigger_id=event.id,
            group_key=key, target=account, source_ip=address, first_at=window[0][0],
            triggered_at=at, detected_at=now,
            evidence_ids=[x[1] for x in window] + [event.id],
        ))
        stats["created"] += 1
    return stats
