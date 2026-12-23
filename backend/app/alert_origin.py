"""Resolve alert origins from the rule and the matching trigger on the same asset."""
from ipaddress import ip_address

from sqlalchemy import select
from app.models import Collector, SecurityEvent


def address(value):
    if not isinstance(value, str) or "%" in value or len(value) > 80:
        return None
    try:
        ip = ip_address(value.strip())
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
        return None
    return str(ip)


def origin(saved, event=None):
    data = event.event_data if event and isinstance(event.event_data, dict) else {}
    fields = {k.lower().replace("_", ""): v for k, v in data.items() if isinstance(k, str)}
    addresses = {a for key in ("ipaddress", "sourceip", "sourceipaddress", "srcip",
                                "sourceaddress", "clientip", "clientaddress", "remoteaddress")
                 if (a := address(fields.get(key)))}
    stored = address(saved)
    if stored:
        addresses.add(stored)
    ip = next(iter(addresses)) if len(addresses) == 1 else None
    basis = ("conflict" if len(addresses) > 1 else "rule" if stored else
             "trigger" if ip else "missing")
    workstation = None
    for key in ("callercomputername", "workstationname", "workstation"):
        value = fields.get(key)
        if isinstance(value, str) and value.strip() not in ("", "-"):
            workstation = value.strip()[:255]
            break
    return dict(ip=ip, basis=basis, workstation=workstation,
                endpoint=event.computer if event else None,
                event_id=event.event_id if event else None,
                event_row_id=event.id if event else None)


def with_origins(db, alerts, render):
    alerts = list(alerts)
    if not alerts:
        return []
    # One bounded query per page. Never use a neighboring event or an inventory IP.
    rows = db.execute(
        select(Collector.asset_id, SecurityEvent.id, SecurityEvent.event_id,
               SecurityEvent.computer, SecurityEvent.event_data)
        .join(Collector, SecurityEvent.collector_id == Collector.id)
        .where(SecurityEvent.id.in_([a.trigger_id for a in alerts]))
    )
    triggers = {(r.asset_id, r.id): r for r in rows}
    result = []
    for a in alerts:
        trigger = triggers.get((a.asset_id, a.trigger_id))
        o = origin(a.source_ip, trigger)
        if a.rule_id == "CNX-008":
            # Rule stores only explicitly recorded source fields. A remote TCP
            # endpoint or DNS query is never reclassified as the source.
            o.update(ip=address(a.source_ip), basis="rule" if address(a.source_ip) else "missing")
        result.append(dict(render(a), origin=o))
    return result
