"""Normalize recorded telemetry, not packet capture or automatic blocking."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address

from sqlalchemy import and_, func, or_, select
from app.alert_origin import address
from app.models import Collector, DetectionAlert, SecurityEvent

TCP_CHANNEL = "CYBERNEX/Network"
TCP_PROVIDER = "CYBERNEX-TCP"
TCP_ID = 65000
IDS_PROVIDER = "Suricata-EVE"
IDS_ID = 65001
WFP_PROVIDER = "Microsoft-Windows-Security-Auditing"
DNS_CHANNEL = "Microsoft-Windows-DNS-Client/Operational"
DNS_PROVIDER = "Microsoft-Windows-DNS-Client"

def kind_filter(kind):
    e = SecurityEvent
    kinds = {
        "tcp": and_(e.channel == TCP_CHANNEL, e.provider == TCP_PROVIDER, e.event_id == TCP_ID),
        "firewall": and_(e.channel == "Security", e.provider == WFP_PROVIDER, e.event_id.in_([5152, 5156, 5157])),
        "dns": and_(e.channel == DNS_CHANNEL, e.provider == DNS_PROVIDER, e.event_id == 3008),
        "ids": and_(e.channel == TCP_CHANNEL, e.provider == IDS_PROVIDER, e.event_id == IDS_ID),
    }
    return kinds[kind] if kind else or_(*kinds.values())

def text(data, key):
    value = data.get(key)
    return value[:1024] if isinstance(value, str) and value.strip() else None

def port(value):
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 5:
        number = int(value)
        return number if 0 <= number <= 65535 else None
    return None

def protocol(value):
    return {"6":"TCP", "17":"UDP", "1":"ICMP", "58":"ICMPv6"}.get(value, value[:24] if value else None)

def observe(event, asset):
    d = event.event_data if isinstance(event.event_data, dict) else {}
    result = dict(id=event.id, asset_id=asset, collector_id=event.collector_id, computer=event.computer,
                  channel=event.channel, event_id=event.event_id, record_id=event.record_id,
                  event_time=event.event_time.replace(tzinfo=timezone.utc),
                  source_ip=None, source_port=None, destination_ip=None, destination_port=None,
                  local_ip=None, local_port=None, remote_ip=None, remote_port=None,
                  protocol=None, direction=None, detail=None, outcome=None)
    if event.provider == TCP_PROVIDER:
        result.update(kind="tcp", local_ip=address(text(d,"LocalAddress")), local_port=port(text(d,"LocalPort")),
                      remote_ip=address(text(d,"RemoteAddress")), remote_port=port(text(d,"RemotePort")),
                      protocol="TCP", direction="Unknown", outcome="Established",
                      detail="PID " + text(d,"OwningProcess") if text(d,"OwningProcess") else None)
    elif event.provider == DNS_PROVIDER:
        result.update(kind="dns", detail=text(d,"QueryName"), outcome=text(d,"QueryStatus"))
    elif event.provider == IDS_PROVIDER:
        result.update(kind="ids", source_ip=address(text(d,"src_ip")), source_port=port(text(d,"src_port")),
                      destination_ip=address(text(d,"dest_ip")), destination_port=port(text(d,"dest_port")),
                      protocol=protocol(text(d,"proto")), detail=text(d,"signature"), outcome="IDS alert")
    else:
        result.update(kind="firewall", source_ip=address(text(d,"SourceAddress")),
                      source_port=port(text(d,"SourcePort")), destination_ip=address(text(d,"DestAddress")),
                      destination_port=port(text(d,"DestPort")), protocol=protocol(text(d,"Protocol")),
                      direction=text(d,"Direction"), outcome="Allowed" if event.event_id == 5156 else "Blocked")
    return result

def related_alerts(db, item, event):
    """Same asset and near-time matching IP, not a causal or maliciousness assertion."""
    ips = set()
    keys = ("remote_ip",) if item["kind"] == "tcp" else ("source_ip","destination_ip")
    for key in keys:
        value = item[key]
        if value and not ip_address(value).is_loopback:
            ips.add(value)
    conditions = [DetectionAlert.trigger_id == event.id]
    if ips:
        conditions.append(and_(DetectionAlert.source_ip.in_(ips),
                               DetectionAlert.triggered_at >= event.event_time - timedelta(minutes=5),
                               DetectionAlert.triggered_at <= event.event_time + timedelta(minutes=5)))
    query = (select(DetectionAlert).where(DetectionAlert.asset_id == item["asset_id"], or_(*conditions))
             .order_by((DetectionAlert.trigger_id == event.id).desc(), DetectionAlert.triggered_at.desc(), DetectionAlert.id.desc()).limit(5))
    return [dict(id=a.id, rule_id=a.rule_id, basis="trigger" if a.trigger_id == event.id else "same asset / IP / ±5 min") for a in db.scalars(query)]

def scan_ids(db, now=None):
    """One alert per recorded IDS signature event per asset; one detector worker."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    candidates = (select(func.min(SecurityEvent.id).label("first_id"), Collector.asset_id.label("asset_id"))
                  .join(Collector, SecurityEvent.collector_id == Collector.id)
                  .where(kind_filter("ids"), SecurityEvent.event_time <= now)
                  .group_by(Collector.asset_id, SecurityEvent.fingerprint).subquery())
    query = (select(SecurityEvent, candidates.c.asset_id).join(candidates, SecurityEvent.id == candidates.c.first_id)
             .where(~select(DetectionAlert.id).where(DetectionAlert.rule_id == "CNX-007",
                    DetectionAlert.trigger_id == SecurityEvent.id).exists()).order_by(SecurityEvent.id)
             .execution_options(yield_per=250))
    stats = dict(candidates=0, created=0, skipped=0)
    for event, asset in db.execute(query):
        stats["candidates"] += 1
        if event.channel != TCP_CHANNEL or event.provider != IDS_PROVIDER:
            stats["skipped"] += 1
            continue
        d = event.event_data if isinstance(event.event_data, dict) else {}
        signature, src, dst = text(d,"signature"), address(text(d,"src_ip")), address(text(d,"dest_ip"))
        priority = text(d,"severity")
        if not (signature and src and dst and priority in {"1","2","3","4"}):
            stats["skipped"] += 1
            continue
        key = sha256(f"CNX-007/{asset}/{event.fingerprint}".encode()).hexdigest()
        db.add(DetectionAlert(rule_id="CNX-007", severity={"1":"high","2":"medium","3":"low","4":"low"}[priority],
                              asset_id=asset, trigger_id=event.id, group_key=key, target=signature[:1024],
                              source_ip=src, first_at=event.event_time, triggered_at=event.event_time,
                              detected_at=now, evidence_ids=[event.id]))
        stats["created"] += 1
    db.flush()
    return stats
