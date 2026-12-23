"""Bounded, synthetic, isolated CYBERNEX performance benchmark.

No network listeners, external reputation calls, production credentials,
Windows collection, or access to the operational database.
"""
import argparse
import asyncio
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from getpass import getpass
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
import statistics
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import httpx
from sqlalchemy import URL, create_engine, func, inspect, select, text
from sqlalchemy.orm import Session

from app.core.auth import get_db
from app.core.collector_auth import generate_collector_key, hash_collector_key
from app.core.security import hash_password
from app.main import app
from app.models import Base, Asset, Collector, User, Role, SecurityEvent, EventSecondCount, ThreatIndicator, ThreatMatch
from app.models.alert import DetectionAlert
from app.detection import scan
from app.cnx002 import scan_success
from app.windows_rules import scan_windows
from app.network_monitor import scan_ids
from app.threat_intelligence import scan_threats

DB_NAME = "cybernexbenchmark"
DB_USER = "cybernex_benchmark"
SCHEMA_REVISION = "0011"
FIXTURE_HASH = hashlib.sha256(b"CYBERNEX synthetic benchmark only").hexdigest()
WINDOWS = "Microsoft-Windows-Security-Auditing"
RULES = tuple(f"CNX-{n:03}" for n in range(1, 9))
MAX_EVENTS = 250_000
READ_PATHS = {
    "events": "events?limit=50",
    "overview": "analytics/overview",
    "event_analytics": "analytics/events?hours=24",
    "alert_analytics": "analytics/alerts?hours=24",
    "response_analytics": "analytics/response?hours=24",
    "attack_coverage": "analytics/attack?hours=24",
    "alert_queue": "alerts?limit=50",
    "network": "network/observations?limit=25",
    "files": "threat-intelligence/file-observations?limit=25",
}
# Local engineering targets, not an industry standard or capacity guarantee.
TARGETS = {"ingestion_events_per_second_min": 250, "batch_p95_ms_max": 500,
           "read_p95_ms_max": 500, "detector_cycle_seconds_max": 30}


class BenchmarkFailure(RuntimeError):
    pass


def require(condition, description):
    if not condition:
        raise BenchmarkFailure(description)


def validate_size(events, collectors, reads):
    require(1 <= collectors <= 16, "Collectors must be between 1 and 16.")
    require(12 * collectors <= events <= MAX_EVENTS,
            f"Events must be between 12 per collector and {MAX_EVENTS}.")
    require(1 <= reads <= 100, "Read samples must be between 1 and 100 per endpoint.")


def distribution(values):
    require(bool(values), "Cannot summarize empty samples.")
    ordered = sorted(values)
    return {"samples": len(ordered), "min_ms": round(ordered[0], 3),
            "p50_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[math.ceil(.95 * len(ordered)) - 1], 3),
            "max_ms": round(ordered[-1], 3)}


def event(index, endpoint, start):
    # Exactly 12 known synthetic events per collector, then mixed background.
    # No operating-system actions, actual network traffic or real indicators.
    code, provider, channel = 4624, WINDOWS, "Security"
    auth = {"TargetUserName": "bench-sequence", "TargetDomainName": "BENCH",
            "IpAddress": "192.0.2.20", "LogonType": "3"}
    data = dict(auth)
    if index < 5:
        code = 4625
    elif index == 5:
        pass
    elif index in (6, 7, 8):
        code = [4720, 4726, 4740][index-6]
        data = {"TargetUserName": "bench-account"}
    elif index == 9:
        code, provider = 1102, "Microsoft-Windows-Eventlog"
        data = {"SubjectUserName": "bench-operator"}
    elif index == 10:
        code, provider, channel = 65001, "Suricata-EVE", "CYBERNEX/Network"
        data = {"src_ip": "192.0.2.20", "dest_ip": "198.51.100.20",
                "src_port": "50000", "dest_port": "443", "proto": "TCP",
                "signature": "BENCHMARK SYNTHETIC IDS observation",
                "signature_id": "100001", "severity": "2"}
    elif index == 11:
        code, provider, channel = 65002, "CYBERNEX-FileHash", "CYBERNEX/File"
        data = {"Sha256": FIXTURE_HASH, "FileName": "benchmark-fixture.txt",
                "SizeBytes": "33", "CollectionMethod": "explicit-local-file"}
    else:
        kind = index % 10
        if kind < 4:
            code = 4624
            data = dict(auth, TargetUserName="bench-normal", IpAddress="192.0.2.21")
        elif kind < 6:
            code = 4625
            # Unique account prevents spurious threshold matches.
            data = dict(auth, TargetUserName=f"bench-single-{index}", IpAddress="192.0.2.21")
        elif kind < 8:
            code, provider, channel = 65000, "CYBERNEX-TCP", "CYBERNEX/Network"
            data = {"LocalAddress": "192.0.2.1", "RemoteAddress": "198.51.100.21",
                    "LocalPort": "50001", "RemotePort": "443", "OwningProcess": "42"}
        elif kind == 8:
            code, provider, channel = 3008, "Microsoft-Windows-DNS-Client", "Microsoft-Windows-DNS-Client/Operational"
            data = {"QueryName": "benchmark.example", "QueryStatus": "0"}
        else:
            code = 5156
            data = {"SourceAddress": "192.0.2.1", "DestAddress": "198.51.100.22",
                    "SourcePort": "50001", "DestPort": "443", "Protocol": "6"}
    return {"event_id": code, "record_id": index+1, "provider": provider,
            "channel": channel, "computer": endpoint, "level": 0,
            "event_time": (start + timedelta(milliseconds=index*2)).isoformat(),
            "event_data": data}


def guard_identity(database, current_user):
    require(database == DB_NAME and current_user in
            {f"{DB_USER}@localhost", f"{DB_USER}@127.0.0.1"},
            "Refusing connection: not the dedicated local benchmark schema and account.")


def mysql_engine(password):
    # No configurable host, destination schema, user, production environment
    # fallback or reuse of the live migration credential.
    require(bool(password), "Benchmark password required.")
    engine = create_engine(URL.create("mysql+pymysql", username=DB_USER, password=password,
                                      host="127.0.0.1", port=3306, database=DB_NAME,
                                      query={"charset": "utf8mb4"}),
                           pool_pre_ping=True, pool_size=5, max_overflow=12,
                           connect_args={"connect_timeout": 5, "read_timeout": 120, "write_timeout": 120})
    try:
        with engine.connect() as conn:
            database, user, version = conn.execute(text("SELECT DATABASE(), CURRENT_USER(), VERSION()")).one()
            guard_identity(database, user)
            schema = inspect(conn)
            require(not schema.get_table_names() and not schema.get_view_names(),
                    "Benchmark database is not empty. Refusing to write or delete existing objects.")
        return engine, version
    except BaseException:
        engine.dispose()
        raise


def migrate_benchmark(engine):
    # Run the project's real Alembic revisions through an isolated connection,
    # rather than its production environment-variable based migrations/env.py.
    from alembic import command
    from alembic.config import Config
    revisions = Path(__file__).resolve().parents[2] / "migrations" / "versions"
    require(revisions.is_dir(), "Cannot find the project's migration revisions.")
    with TemporaryDirectory(prefix="cnx-benchmark-migrations-") as tmp:
        folder = Path(tmp)
        shutil.copytree(revisions, folder / "versions", ignore=shutil.ignore_patterns("__pycache__"))
        (folder / "env.py").write_text(
            "from alembic import context\n"
            "connection = context.config.attributes['connection']\n"
            "context.configure(connection=connection)\n"
            "with context.begin_transaction():\n"
            "    context.run_migrations()\n", encoding="utf-8")
        config = Config()
        config.set_main_option("script_location", str(folder).replace("%", "%%"))
        with engine.begin() as conn:
            guard_identity(*conn.execute(text("SELECT DATABASE(), CURRENT_USER()")).one())
            require(not inspect(conn).get_table_names() and not inspect(conn).get_view_names(),
                    "Benchmark database is not empty.")
            config.attributes["connection"] = conn
            command.upgrade(config, SCHEMA_REVISION)
            require(conn.scalar(text("SELECT version_num FROM alembic_version")) == SCHEMA_REVISION,
                    f"Benchmark migration revision is not {SCHEMA_REVISION}.")


def seed(engine, collectors, time_start):
    password = secrets.token_urlsafe(32)
    with Session(engine) as db, db.begin():
        role = db.scalar(select(Role).where(Role.name == "admin"))
        if role is None:
            role = Role(name="admin", description="Benchmark fixture only")
            db.add(role)
            db.flush()
        user = User(email="benchmark@example.com", full_name="BENCHMARK ONLY",
                    role_id=role.id, password_hash=hash_password(password), is_active=True)
        db.add(user)
        db.flush()
        db.add(ThreatIndicator(kind="sha256", value=FIXTURE_HASH, source="BENCHMARK SYNTHETIC",
                               confidence="low", note="Synthetic hash only, not a threat verdict.",
                               active=True, version=0, created_by=user.id, updated_by=user.id,
                               active_since=time_start.replace(tzinfo=None)-timedelta(minutes=1)))
        endpoints = []
        for n in range(collectors):
            name = f"BENCHMARK-{n+1:02}"
            asset = Asset(hostname=name, os_family="windows", ip_address=None,
                          description="Synthetic load fixture only")
            db.add(asset)
            db.flush()
            key = generate_collector_key()
            record = Collector(asset_id=asset.id, name="Benchmark synthetic collector",
                               token_hash=hash_collector_key(key))
            db.add(record)
            endpoints.append((name, key))
    return password, endpoints


async def api(client, method, path, headers=None, payload=None):
    started = perf_counter()
    response = await client.request(method, "/api/v1/"+path, headers=headers, json=payload)
    elapsed = (perf_counter()-started)*1000
    require(response.status_code == 200,
            f"{method} {path.split('?')[0]} returned HTTP {response.status_code}.")
    return response.json(), elapsed


def detect_cycle(engine, logical_now):
    durations = {}
    results = {}
    def run(name, task):
        started = perf_counter()
        with Session(engine) as db, db.begin():
            result = task(db, now=logical_now)
        durations[name] = round((perf_counter()-started)*1000, 3)
        if name == "CNX-003..006":
            results.update(result)
        else:
            results[name] = result
    started = perf_counter()
    run("CNX-001", scan)
    run("CNX-002", scan_success)
    run("CNX-003..006", scan_windows)
    run("CNX-007", scan_ids)
    run("CNX-008", scan_threats)
    return {"elapsed_seconds": round(perf_counter()-started, 3),
            "group_ms": durations, "rules": results}


async def gather_strict(tasks, stop):
    # Let in-flight ASGI handlers finish before closing their sessions or
    # disposing the engine. Cancelling synchronous DB work via an awaiting
    # coroutine can race with request dependency teardown.
    first_failure = []

    async def run(task):
        try:
            return await task
        except BaseException as exc:
            if not first_failure:
                first_failure.append(exc)
            stop.set()
            raise

    group = asyncio.gather(*(run(task) for task in tasks), return_exceptions=True)
    try:
        results = await asyncio.shield(group)
    except asyncio.CancelledError:
        stop.set()
        await asyncio.shield(group)
        raise
    if first_failure:
        raise first_failure[0]
    return results


async def workload(engine, total, collectors, reads, progress=print):
    validate_size(total, collectors, reads)
    start = datetime.now(timezone.utc)-timedelta(minutes=20)
    logical_now = (start+timedelta(minutes=10)).replace(tzinfo=None)
    password, endpoints = seed(engine, collectors, start)

    def isolated_db():
        with Session(engine) as db:
            yield db
    original = app.dependency_overrides.get(get_db)
    previous_secret = os.environ.get("CYBERNEX_JWT_SECRET")
    previous_password = os.environ.pop("CYBERNEX_DB_PASSWORD", None)
    app.dependency_overrides[get_db] = isolated_db
    os.environ["CYBERNEX_JWT_SECRET"] = secrets.token_urlsafe(48)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://benchmark.invalid") as client:
            login, _ = await api(client, "POST", "auth/login",
                                 payload={"email": "benchmark@example.com", "password": password})
            # Fresh tokens for separate read phase to avoid expiry on a slow machine.
            del login
            require((await client.get("/api/v1/analytics/attack")).status_code == 401,
                    "Anonymous API access unexpectedly allowed.")
            require((await client.post("/api/v1/events/batch", json={"events":[event(0,"BENCHMARK",start)]})).status_code == 401,
                    "Anonymous ingestion unexpectedly allowed.")
            samples, completed = [], 0
            ingestion_stop = asyncio.Event()
            concurrent_replayed = 0
            progress(f"Ingesting {total:,} synthetic events through the real authenticated API...")
            async def ingest(n, endpoint, key):
                nonlocal completed, concurrent_replayed
                count = total//collectors + (n < total % collectors)
                headers = {"X-CYBERNEX-Collector-Key": key}
                for offset in range(0, count, 50):
                    if ingestion_stop.is_set():
                        return None
                    batch = [event(i, endpoint, start) for i in range(offset, min(offset+50, count))]
                    if engine.dialect.name == "mysql" and n == 0 and offset == 0:
                        # Exercise the real MySQL same-collector serialization
                        # against a simultaneously submitted identical batch.
                        pair = await gather_strict(
                            (api(client, "POST", "events/batch", headers, {"events": batch})
                             for _ in range(2)), ingestion_stop)
                        require(sorted(r["accepted"] for r, _ in pair) == [0, len(batch)]
                                and all(r["accepted"] + r["duplicates"] == len(batch) for r, _ in pair),
                                "Concurrent duplicate replay was not idempotent.")
                        samples.extend(ms for _, ms in pair)
                        concurrent_replayed = len(batch)
                    else:
                        response, ms = await api(client, "POST", "events/batch", headers, {"events":batch})
                        require(response["accepted"] == len(batch) and response["duplicates"] == 0,
                                "Ingestion count mismatch.")
                        samples.append(ms)
                    previous = completed
                    completed += len(batch)
                    if previous//10000 < completed//10000:
                        progress(f"  accepted {completed:,}/{total:,}")
                batch = [event(i, endpoint, start) for i in range(min(50,count))]
                return headers, batch
            begun = perf_counter()
            batches = await gather_strict((ingest(n, *pair) for n,pair in enumerate(endpoints)), ingestion_stop)
            seconds = perf_counter()-begun
            replayed = 0
            for headers, batch in batches:
                response, _ = await api(client, "POST", "events/batch", headers, {"events":batch})
                require(response["accepted"] == 0 and response["duplicates"] == len(batch),
                        "Duplicate replay was not idempotent.")
                replayed += len(batch)
            with Session(engine) as db:
                stored = db.scalar(select(func.count(SecurityEvent.id)))
                require(stored == total, "Stored event count disagrees with accepted count.")
                aggregate_total, aggregate_rows = db.execute(
                    select(func.coalesce(func.sum(EventSecondCount.n), 0), func.count())
                    .select_from(EventSecondCount)).one()
                require(aggregate_total == stored, "Derived event count disagrees with raw events.")
            ingestion = {"accepted": completed, "stored": stored, "duplicate_replay": replayed,
                         "concurrent_duplicate_replay": concurrent_replayed,
                         "rollup_total": int(aggregate_total), "rollup_rows": aggregate_rows,
                         "elapsed_seconds": round(seconds,3),
                         "events_per_second": round(completed/seconds, 2), "batch_latency": distribution(samples)}
            progress(f"Ingested {completed:,}; duplicates safely skipped: {replayed + concurrent_replayed}. Running detector...")
            first = detect_cycle(engine, logical_now)
            second = detect_cycle(engine, logical_now)
            actual = {name: first["rules"][name]["created"] for name in RULES}
            require(actual == dict.fromkeys(RULES,collectors), "Unexpected first-pass rule counts.")
            require(all(second["rules"][name]["created"] == 0 for name in RULES),
                    "Detector replay produced additional alerts.")
            with Session(engine) as db:
                counts = dict(db.execute(select(DetectionAlert.rule_id,func.count()).group_by(DetectionAlert.rule_id)).all())
                require(counts == actual, "Persisted rule counts differ from detector results.")
                require(db.scalar(select(func.count(ThreatMatch.alert_id))) == collectors,
                        "Unexpected IOC evidence snapshot count.")
                alert_id = db.scalar(select(DetectionAlert.id).where(DetectionAlert.rule_id=="CNX-003").limit(1))
            with Session(engine) as db:
                event_groups = {(c, p, i): n for c, p, i, n in db.execute(
                    select(SecurityEvent.channel, SecurityEvent.provider, SecurityEvent.event_id, func.count())
                    .group_by(SecurityEvent.channel, SecurityEvent.provider, SecurityEvent.event_id)
                    .order_by(func.count().desc(), SecurityEvent.channel, SecurityEvent.provider, SecurityEvent.event_id))}
            expected_channels = defaultdict(int)
            for (channel, _, _), n in event_groups.items():
                expected_channels[channel] += n
            expected_top = [dict(channel=c, provider=p, event_id=i, count=n)
                            for (c, p, i), n in list(event_groups.items())[:10]]
            expected_totals = dict(events=total,
                successful_logons=event_groups.get(("Security", WINDOWS, 4624), 0),
                failed_logons=event_groups.get(("Security", WINDOWS, 4625), 0))
            progress(f"Detector first pass: {first['elapsed_seconds']}s; replay: {second['elapsed_seconds']}s.")
            login, _ = await api(client, "POST", "auth/login",
                                 payload={"email": "benchmark@example.com", "password": password})
            headers = {"Authorization":"Bearer "+login["access_token"]}
            paths = dict(READ_PATHS, alert_detail=f"alerts/{alert_id}", alert_evidence=f"alerts/{alert_id}/evidence")
            times = defaultdict(list)
            # Four concurrent clients, bounded requests; measure steady request
            # timings after one explicit warm-up per endpoint.
            for name, path in paths.items():
                result, _ = await api(client, "GET", path, headers)
                if name == "overview":
                    require(result["stored_events"] == total, "Overview total mismatch.")
                elif name == "event_analytics":
                    require(result["totals"] == expected_totals
                            and result["by_channel"] == dict(expected_channels)
                            and result["top_events"] == expected_top
                            and sum(b["events"] for b in result["timeline"]) == total,
                            "Event analytics aggregate mismatch.")
                elif name == "attack_coverage":
                    require(result["summary"]["total"] == collectors*8, "ATT&CK alert total mismatch.")
                elif name == "alert_detail":
                    require(result["attack"]["trigger_status"] == "consistent", "ATT&CK trigger mismatch.")
                elif name == "alert_evidence":
                    require(len(result["events"])==1 and not result["missing_ids"], "Alert evidence mismatch.")
            progress(f"Reading {len(paths)} endpoints with four bounded concurrent requests...")
            semaphore = asyncio.Semaphore(4)
            read_stop = asyncio.Event()
            async def read(name,path):
                async with semaphore:
                    if read_stop.is_set():
                        return
                    _, duration = await api(client,"GET",path,headers)
                    times[name].append(duration)
            # Interleave routes per iteration rather than one large same-route run.
            begun = perf_counter()
            await gather_strict((read(name,path) for _ in range(reads) for name,path in paths.items()), read_stop)
            read_seconds = perf_counter()-begun
            latency = {name: distribution(times[name]) for name in paths}
            targets = {
                "ingestion_throughput": ingestion["events_per_second"] >= TARGETS["ingestion_events_per_second_min"],
                "batch_p95": ingestion["batch_latency"]["p95_ms"] <= TARGETS["batch_p95_ms_max"],
                "all_read_p95": all(x["p95_ms"] <= TARGETS["read_p95_ms_max"] for x in latency.values()),
                "initial_detector_cycle": first["elapsed_seconds"] <= TARGETS["detector_cycle_seconds_max"],
                "repeat_detector_cycle": second["elapsed_seconds"] <= TARGETS["detector_cycle_seconds_max"],
            }
            return {"integrity_pass": True, "events": total, "collectors": collectors,
                    "ingestion": ingestion, "detector_first": first, "detector_repeat": second,
                    "stored_alerts_by_rule": counts, "read_samples_per_endpoint": reads,
                    "read_elapsed_seconds": round(read_seconds,3), "read_latency": latency,
                    "local_targets": TARGETS, "target_met": targets}
    finally:
        if original is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = original
        if previous_password is not None:
            os.environ["CYBERNEX_DB_PASSWORD"] = previous_password
        if previous_secret is None:
            os.environ.pop("CYBERNEX_JWT_SECRET", None)
        else:
            os.environ["CYBERNEX_JWT_SECRET"] = previous_secret


def execute(options):
    validate_size(options.events, options.collectors, options.reads)
    if options.output.exists():
        raise BenchmarkFailure("Output already exists; choose a new report filename.")
    options.output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="cnx-benchmark-") as tmp:
        if options.mysql:
            require(sys.stdin.isatty(), "Run MySQL benchmark interactively at a terminal.")
            engine, version = mysql_engine(getpass("Dedicated benchmark MySQL password: "))
            mode = "MySQL dedicated migrated schema"
        else:
            engine = create_engine(URL.create("sqlite+pysqlite", database=str(Path(tmp)/"benchmark.db")),
                                   connect_args={"timeout": 30, "check_same_thread": False})
            mode = "SQLite temporary model schema (smoke only)"
            with engine.connect() as conn:
                version = conn.scalar(text("SELECT sqlite_version()"))
        try:
            if options.mysql:
                print(f"Preparing empty dedicated benchmark schema with Alembic {SCHEMA_REVISION}...", flush=True)
                migrate_benchmark(engine)
            else:
                Base.metadata.create_all(engine)
            report = asyncio.run(workload(engine, options.events, options.collectors, options.reads,
                                          progress=lambda msg: print(msg,flush=True)))
        finally:
            engine.dispose()
        report.update(mode=mode, database_version=version,
                      schema_revision=SCHEMA_REVISION if options.mysql else None,
                      measured_at_utc=datetime.now(timezone.utc).isoformat(),
                      python=platform.python_version(), os=platform.system(), cpu_logical=os.cpu_count(),
                      workload="Synthetic fixtures; in-process ASGI HTTP transport; separate ingestion, detection and read phases.",
                      limitations=["No socket, TLS, proxy or browser timing.", "No production data, live collector, or external provider requests.",
                                   "Single-machine bounded run; not a production capacity or SLA certification.",
                                   "No concurrent detection and ingestion, soak, failover, or multi-tenant validation."])
        with options.output.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
        print("Integrity validation: PASS")
        print("Throughput:", report["ingestion"]["events_per_second"], "events/sec")
        print("Batch p95:", report["ingestion"]["batch_latency"]["p95_ms"], "ms")
        print("Detector first/repeat:", report["detector_first"]["elapsed_seconds"],
              "/", report["detector_repeat"]["elapsed_seconds"], "seconds")
        for name, sample in report["read_latency"].items():
            print(f"  {name}: p95 {sample['p95_ms']} ms ({sample['samples']} samples)")
        print("Local targets:", "ALL MET" if all(report["target_met"].values()) else "REVIEW REQUIRED")
        print("JSON report:", options.output)
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysql", action="store_true", help="Use empty dedicated local cybernexbenchmark schema only.")
    parser.add_argument("--events", type=int, default=1000)
    parser.add_argument("--collectors", type=int, default=2)
    parser.add_argument("--reads", type=int, default=10)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    try:
        return execute(options)
    except BenchmarkFailure as exc:
        print("Benchmark stopped:", exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Benchmark interrupted. No successful report written.", file=sys.stderr)
        return 130
    except Exception as exc:
        # Do not print driver error strings, credentials, or event payloads.
        print("Benchmark failed:", type(exc).__name__, "(review dedicated test schema and settings)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
