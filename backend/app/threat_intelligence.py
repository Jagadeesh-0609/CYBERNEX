"""Exact IP/domain/SHA-256 matching; no reputation calls or inference of an attacker."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import re

from sqlalchemy import and_, or_, select
from app.alert_origin import address
from app.models import Collector, DetectionAlert, SecurityEvent, ThreatIndicator, ThreatMatch
from app.reputation import evidence_snapshot
from app.file_telemetry import file_filter, is_file_event, normalize_sha256, validate_fields
from app.network_monitor import kind_filter, TCP_CHANNEL, TCP_PROVIDER, DNS_PROVIDER, IDS_PROVIDER, WFP_PROVIDER

RULE = "CNX-008"
CONFIDENCE = {"low": 1, "medium": 2, "high": 3}
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def normalize(kind, value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if kind == "ip":
        ip = address(value)
        if not ip or ip_address(ip).is_loopback:
            return None
        return ip
    if kind == "sha256":
        return normalize_sha256(value)
    if kind != "domain":
        return None
    if value.endswith("."):
        value = value[:-1]
    # Exact ASCII DNS names, including already-encoded IDNA names. Not URLs,
    # wildcard suffixes, IP literals, hostnames without a suffix or CIDRs.
    if not value.isascii():
        return None
    value = value.lower()
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or not all(DOMAIN_LABEL.fullmatch(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return value


def candidates():
    e = SecurityEvent
    return or_(file_filter(), kind_filter(None), and_(e.channel == "Security", e.provider == WFP_PROVIDER, e.event_id.in_([4624,4625])))


def observed(event):
    """Return only documented fields of accepted event types; no inventory IP."""
    d = event.event_data if isinstance(event.event_data, dict) else {}
    fields = []
    source = None
    if is_file_event(event):
        try:
            validated = validate_fields(d)
        except ValueError:
            return [], None
        return [("sha256", validated["Sha256"], "Sha256", "Explicit local file observation")], None
    if event.channel == TCP_CHANNEL and event.provider == TCP_PROVIDER and event.event_id == 65000:
        fields = [("ip", "RemoteAddress", "Remote endpoint (direction unknown)")]
    elif event.channel == TCP_CHANNEL and event.provider == IDS_PROVIDER and event.event_id == 65001:
        fields = [("ip", "src_ip", "Recorded source"), ("ip", "dest_ip", "Recorded destination")]
        source = address(d.get("src_ip"))
    elif event.channel == "Security" and event.provider == WFP_PROVIDER:
        if event.event_id in (4624,4625):
            fields = [("ip", "IpAddress", "Recorded logon source")]
            source = address(d.get("IpAddress"))
        elif event.event_id in (5152,5156,5157):
            fields = [("ip","SourceAddress","Recorded source"), ("ip","DestAddress","Recorded destination")]
            source = address(d.get("SourceAddress"))
    elif event.channel == "Microsoft-Windows-DNS-Client/Operational" and event.provider == DNS_PROVIDER and event.event_id == 3008:
        fields = [("domain", "QueryName", "Recorded DNS query")]
    values = []
    for kind, field, label in fields:
        value = normalize(kind, d.get(field))
        if value:
            values.append((kind, value, field, label))
    return values, source


def utc_string(at):
    return at.replace(tzinfo=timezone.utc).isoformat()


def scan_threats(db, now=None):
    """Single worker, rolling hour of event time, active watchlist only.

    One alert per event, and at most one alert for a matching indicator/field
    set per asset per fixed 15-minute UTC bucket. No historical backfill.
    """
    now = now or datetime.now(timezone.utc)
    if now.tzinfo:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    stats = dict(scanned=0, matched=0, created=0)
    indicators = {(i.kind,i.value):i for i in db.scalars(
        select(ThreatIndicator).where(ThreatIndicator.active.is_(True), ThreatIndicator.active_since <= now)
    )}
    if not indicators:
        return stats
    since = max(now - timedelta(hours=1), min(i.active_since for i in indicators.values()))
    group_since = since.replace(minute=(since.minute//15)*15, second=0, microsecond=0)
    groups = set(db.scalars(select(DetectionAlert.group_key).where(
        DetectionAlert.rule_id == RULE, DetectionAlert.triggered_at >= group_since)))
    query = (select(SecurityEvent, Collector.asset_id)
             .join(Collector, SecurityEvent.collector_id == Collector.id)
             .where(candidates(), SecurityEvent.event_time >= since, SecurityEvent.event_time <= now,
                    ~select(DetectionAlert.id).where(DetectionAlert.rule_id == RULE,
                        DetectionAlert.trigger_id == SecurityEvent.id).exists())
             .order_by(SecurityEvent.event_time, SecurityEvent.id))
    pending = []
    snapshots = {}
    # Consume the result before inserting, also for MySQL.
    for event, asset in db.execute(query):
        stats["scanned"] += 1
        fields, source = observed(event)
        matches = []
        for kind, value, field, label in fields:
            i = indicators.get((kind,value))
            if i is not None and event.event_time >= i.active_since:
                if i.id not in snapshots:
                    snapshots[i.id]=evidence_snapshot(db,i,now)
                match=dict(indicator_id=i.id, kind=kind, value=value, source=i.source,
                           confidence=i.confidence, field=field, role=label,
                           active_since=utc_string(i.active_since))
                if kind == "sha256":
                    match["file"] = dict(name=event.event_data["FileName"], size_bytes=int(event.event_data["SizeBytes"]), method=event.event_data["CollectionMethod"])
                if snapshots[i.id]:
                    match["reputation"]=snapshots[i.id]
                matches.append(match)
        if not matches:
            continue
        stats["matched"] += 1
        bucket = event.event_time.replace(minute=(event.event_time.minute//15)*15, second=0, microsecond=0)
        key = sha256(repr((RULE,asset,bucket.isoformat(),sorted((m["indicator_id"],m["active_since"],m["field"]) for m in matches))).encode()).hexdigest()
        if key in groups:
            continue
        groups.add(key)
        a = DetectionAlert(rule_id=RULE, severity=max((m["confidence"] for m in matches), key=CONFIDENCE.get),
                           asset_id=asset, trigger_id=event.id, group_key=key,
                           target="; ".join(dict.fromkeys(m["value"] for m in matches)),
                           source_ip=source, first_at=event.event_time, triggered_at=event.event_time,
                           detected_at=now, evidence_ids=[event.id])
        pending.append((a,matches))
    db.add_all([a for a,_ in pending])
    db.flush()
    db.add_all([ThreatMatch(alert_id=a.id, indicators=m) for a,m in pending])
    db.flush()
    stats["created"] = len(pending)
    return stats
