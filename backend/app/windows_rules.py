"""Single-event detections for the Windows Security channel. Run one worker."""
from datetime import datetime, timezone
from hashlib import sha256

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.detection import PROVIDER, clean
from app.models import Collector, SecurityEvent
from app.models.alert import DetectionAlert

RULES = {
    4720: ("CNX-003", PROVIDER, "medium"),
    4726: ("CNX-004", PROVIDER, "medium"),
    4740: ("CNX-005", PROVIDER, "medium"),
    1102: ("CNX-006", "Microsoft-Windows-Eventlog", "critical"),
}


def scan_windows(db: Session, now=None):
    """Alert once per asset and source fingerprint. Caller owns the transaction."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    totals = {}
    for code, (rule, provider, severity) in RULES.items():
        # Pick one event when two collectors on the same asset reported it.
        candidates = (
            select(func.min(SecurityEvent.id).label("first_id"),
                   Collector.asset_id.label("asset_id"))
            .join(Collector, SecurityEvent.collector_id == Collector.id)
            .where(SecurityEvent.event_id == code,
                   SecurityEvent.channel == "Security",
                   SecurityEvent.provider == provider,
                   SecurityEvent.event_time <= now)
            .group_by(Collector.asset_id, SecurityEvent.fingerprint)
            .subquery()
        )
        query = (
            select(SecurityEvent, candidates.c.asset_id)
            .join(candidates, SecurityEvent.id == candidates.c.first_id)
            .where(~select(DetectionAlert.id).where(
                DetectionAlert.rule_id == rule,
                DetectionAlert.trigger_id == SecurityEvent.id,
            ).exists())
            .order_by(SecurityEvent.id)
            .execution_options(yield_per=250)
        )
        stats = totals[rule] = dict(candidates=0, created=0)
        for row, asset_id in db.execute(query):
            if row.channel.casefold() != "security" or row.provider.casefold() != provider.casefold():
                continue
            stats["candidates"] += 1
            data = row.event_data if isinstance(row.event_data, dict) else {}
            target = ("Windows Security log" if code == 1102 else
                      clean(data.get("TargetUserName")) or "(unknown account)")
            key = sha256(f"{rule}/{asset_id}/{row.fingerprint}".encode()).hexdigest()
            db.add(DetectionAlert(
                rule_id=rule, severity=severity, asset_id=asset_id,
                trigger_id=row.id, group_key=key, target=target[:1024],
                source_ip=None, first_at=row.event_time, triggered_at=row.event_time,
                detected_at=now, evidence_ids=[row.id],
            ))
            stats["created"] += 1
        db.flush()
    return totals
