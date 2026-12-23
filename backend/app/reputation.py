"""Opt-in external report retrieval. No uploads, scanning endpoint, or raw payload storage."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
import json
import os
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.models import IndicatorAudit, ReputationCheck, ReputationPolicy, Role, ThreatIndicator

PROVIDERS = ("virustotal", "abuseipdb")
KEYS = {"virustotal":"CYBERNEX_VIRUSTOTAL_API_KEY","abuseipdb":"CYBERNEX_ABUSEIPDB_API_KEY"}
TTL = timedelta(hours=24)
DAILY_LIMIT = 30  # local safety ceiling, not provider entitlement
MIN_INTERVAL = timedelta(seconds=60)
MAX_RESPONSE = 1024 * 1024
# Extra conservative exclusions across Python ipaddress versions.
SPECIAL_NETWORKS = tuple(ip_network(n) for n in (
    "192.0.0.0/24","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24",
    "100.64.0.0/10","2001::/23","2001:db8::/32","2002::/16","64:ff9b::/96","64:ff9b:1::/48"))
SPECIAL_SUFFIXES = {"local","localhost","internal","test","invalid","example","onion","arpa","home","lan","corp","alt"}


def eligible(provider, kind, value):
    from app.threat_intelligence import normalize
    if provider not in PROVIDERS or normalize(kind,value) != value:
        return False
    if kind == "ip":
        ip = ip_address(value)
        return (ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local)
                and not any(ip.version==n.version and ip in n for n in SPECIAL_NETWORKS))
    # A hash may identify confidential content. Explicit consent is still required.
    if kind == "sha256":
        return provider == "virustotal"
    # DNS names cannot be proven public from syntax. The administrator must
    # explicitly attest public, non-confidential scope. No DNS resolution.
    if provider != "virustotal" or kind != "domain":
        return False
    return value.split(".")[-1] not in SPECIAL_SUFFIXES and not any(
        value == example or value.endswith("." + example) for example in ("example.com","example.net","example.org"))


def utc(at):
    return at.replace(tzinfo=timezone.utc).isoformat() if at else None


def record_audit(db, indicator_id, actor, action, before, after, now):
    db.add(IndicatorAudit(indicator_id=indicator_id,actor_id=actor,action=action,
                          occurred_at=now,before_state=before,after_state=after))


def policy_state(p):
    return dict(provider=p.provider,enabled=p.enabled,version=p.version,
                changed_by=p.changed_by,changed_at=utc(p.changed_at)) if p else None


def revoke_policies(db, indicator, actor, now):
    for p in db.scalars(select(ReputationPolicy).where(
            ReputationPolicy.indicator_id==indicator.id, ReputationPolicy.enabled.is_(True)).with_for_update()):
        before=policy_state(p)
        p.enabled=False
        p.version+=1
        p.changed_at=now
        p.changed_by=actor
        p.next_due=None
        record_audit(db,indicator.id,actor,"reputation_revoked",before,policy_state(p),now)


def check_view(c):
    return dict(provider=c.provider,status=c.status,checked_at=utc(c.finished_at),started_at=utc(c.started_at),
                summary=c.summary,policy_version=c.policy_version)


def latest(db, indicator_id, provider):
    return db.scalar(select(ReputationCheck).where(ReputationCheck.indicator_id==indicator_id,
        ReputationCheck.provider==provider).order_by(ReputationCheck.id.desc()).limit(1))


def reputation_view(db, i, now):
    result=[]
    for provider in PROVIDERS:
        p=db.get(ReputationPolicy,(i.id,provider))
        check=latest(db,i.id,provider)
        fresh=bool(p and p.enabled and i.active and check and check.policy_version==p.version and
                   check.status=="ok" and check.finished_at and now-TTL < check.finished_at <= now)
        result.append(dict(provider=provider,eligible=eligible(provider,i.kind,i.value),
                           enabled=bool(p and p.enabled and i.active),
                           version=p.version if p else 0,next_due=utc(p.next_due) if p else None,
                           latest=check_view(check) if check else None,fresh=fresh))
    return result


def evidence_snapshot(db, i, now):
    # Only successful, fresh checks under CURRENT consent are copied, never
    # a later lookup into older alerts. No provider verdict changes severity.
    return [p["latest"] for p in reputation_view(db,i,now) if p["fresh"]]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_json(request):
    opener=build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    with opener.open(request,timeout=6) as response:
        if response.status != 200:
            raise ValueError("Unexpected response status")
        data=response.read(MAX_RESPONSE+1)
        if len(data)>MAX_RESPONSE:
            raise ValueError("Response too large")
        return json.loads(data)


def count(value, max_value=2**31-1):
    if type(value) is not int or not 0<=value<=max_value:
        raise ValueError("Invalid counter")
    return value


def vt_summary(payload, kind, value):
    from app.threat_intelligence import normalize
    data=payload["data"]
    expected_type = {"ip":"ip_address","domain":"domain","sha256":"file"}[kind]
    if data["type"]!=expected_type or normalize(kind,data["id"])!=value:
        raise ValueError("Mismatched indicator")
    attrs=data["attributes"]
    if kind=="sha256" and "sha256" in attrs and normalize(kind,attrs["sha256"])!=value:
        raise ValueError("Mismatched file attribute")
    stats=attrs["last_analysis_stats"]
    # Missing is not zero. Require known core counters, keep optional timeout.
    result={k:count(stats[k]) for k in ("malicious","suspicious","harmless","undetected")}
    if "timeout" in stats:
        result["timeout"]=count(stats["timeout"])
    if "last_analysis_date" in attrs:
        stamp=count(attrs["last_analysis_date"],253402300799)
        result["analysis_at"]=datetime.fromtimestamp(stamp,timezone.utc).isoformat()
    return result


def abuse_summary(payload, value):
    from app.threat_intelligence import normalize
    data=payload["data"]
    if normalize("ip",data["ipAddress"])!=value or data.get("isPublic") is not True:
        raise ValueError("Mismatched or non-public indicator")
    return dict(abuse_confidence=count(data["abuseConfidenceScore"],100),
                total_reports=count(data["totalReports"]),max_age_days=30)


def fetch_report(provider,kind,value,key,transport=read_json):
    """Fixed HTTPS hosts, GET only, key in header. Never send notes or host data."""
    if not eligible(provider,kind,value):
        return "ineligible",None
    if not key or any(c in key for c in "\r\n"):
        return "auth_error",None
    if provider=="virustotal":
        endpoint={"ip":"ip_addresses","domain":"domains","sha256":"files"}[kind]
        req=Request("https://www.virustotal.com/api/v3/"+endpoint+"/"+quote(value,safe=""),
                    headers={"Accept":"application/json","x-apikey":key},method="GET")
    else:
        req=Request("https://api.abuseipdb.com/api/v2/check?"+urlencode({"ipAddress":value,"maxAgeInDays":30}),
                    headers={"Accept":"application/json","Key":key},method="GET")
    try:
        payload=transport(req)
        return "ok",vt_summary(payload,kind,value) if provider=="virustotal" else abuse_summary(payload,value)
    except HTTPError as exc:
        code=exc.code
        exc.close()
        return {401:"auth_error",403:"auth_error",402:"plan_restricted",404:"not_found",429:"rate_limited"}.get(code,"http_error"),None
    except (URLError,TimeoutError,OSError):
        return "network_error",None
    except (KeyError,TypeError,ValueError,OverflowError):
        return "invalid_response",None


def configured_keys():
    if os.environ.get("CYBERNEX_REPUTATION_ENABLED")!="1":
        return {}
    return {p:os.environ[var] for p,var in KEYS.items() if os.environ.get(var)}


def claim(engine,provider,now):
    """Durably reserve a request before sending. All workers use same gate.

    The admin role row is a short transaction lock shared by operator writes;
    no external HTTP request runs under that lock.
    """
    with Session(engine) as db,db.begin():
        if db.scalar(select(Role.id).where(Role.name=="admin").with_for_update()) is None:
            return None
        recent=db.scalar(select(ReputationCheck).where(ReputationCheck.provider==provider)
                         .order_by(ReputationCheck.started_at.desc(),ReputationCheck.id.desc()).limit(1))
        if recent and (recent.started_at>now-MIN_INTERVAL or
                (recent.status in ("rate_limited","auth_error","plan_restricted") and recent.started_at>now-TTL)):
            return None
        total=db.scalar(select(func.count()).select_from(ReputationCheck).where(
            ReputationCheck.provider==provider,ReputationCheck.started_at>now-TTL))
        if total>=DAILY_LIMIT:
            return None
        due=db.execute(select(ReputationPolicy,ThreatIndicator)
                       .join(ThreatIndicator,ThreatIndicator.id==ReputationPolicy.indicator_id)
                       .where(ReputationPolicy.provider==provider,ReputationPolicy.enabled.is_(True),
                              ReputationPolicy.next_due<=now,ThreatIndicator.active.is_(True))
                       .order_by(ReputationPolicy.next_due,ReputationPolicy.indicator_id).limit(1).with_for_update()).first()
        if not due:
            return None
        p,i=due
        if not eligible(provider,i.kind,i.value):
            before=policy_state(p)
            p.enabled=False
            p.next_due=None
            p.version+=1
            p.changed_at=now
            record_audit(db,i.id,None,"reputation_ineligible",before,policy_state(p),now)
            return None
        check=ReputationCheck(indicator_id=i.id,provider=provider,policy_version=p.version,started_at=now,
                              status="pending",finished_at=None,summary=None)
        # Crash-safe reservation; next attempt at most after TTL.
        p.next_due=now+TTL
        db.add(check)
        db.flush()
        return dict(id=check.id,indicator_id=i.id,provider=provider,version=p.version,kind=i.kind,value=i.value)


def run_once(engine,keys,now=None,transport=read_json,clock=None):
    """One bounded attempt per configured provider. Never prints indicator/key."""
    if clock is None:
        clock=lambda: datetime.now(timezone.utc).replace(tzinfo=None)
    now=now or clock()
    result={}
    for provider in PROVIDERS:
        key=keys.get(provider)
        if not key:
            continue
        job=claim(engine,provider,now)
        if not job:
            result[provider]="idle"
            continue
        # Recheck current consent immediately before request. A revocation
        # after dispatch cannot retract a request already sent.
        with Session(engine) as db:
            p=db.get(ReputationPolicy,(job["indicator_id"],provider))
            i=db.get(ThreatIndicator,job["indicator_id"])
            allowed=bool(p and p.enabled and p.version==job["version"] and i and i.active and
                         i.kind==job["kind"] and i.value==job["value"])
        status,summary=fetch_report(provider,job["kind"],job["value"],key,transport) if allowed else ("cancelled",None)
        finished=max(now,clock())
        with Session(engine) as db,db.begin():
            db.scalar(select(Role.id).where(Role.name=="admin").with_for_update())
            c=db.get(ReputationCheck,job["id"])
            c.status,c.finished_at,c.summary=status,finished,summary
            p=db.get(ReputationPolicy,(job["indicator_id"],provider))
            if p and p.enabled and p.version==job["version"]:
                retry=timedelta(hours=1) if status in ("network_error","http_error","invalid_response") else TTL
                p.next_due=finished+retry
        result[provider]=status
    return result
