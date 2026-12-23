# CYBERNEX isolated performance validation

This benchmark is a repeatable engineering workload, not production capacity or
security-efficacy certification. It creates synthetic records only, performs no
Windows operations, uses no packet capture and never queries threat reputation
providers. No operational schema, application database credential, migration
credential, JWT secret, collector key or provider API key is required.

## 1. Installation and functional check

From the backend virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_benchmark.py -v
.\.venv\Scripts\python.exe -m pytest tests -q
```

The SQLite smoke uses a new file inside a temporary directory, creates the model
schema, and deletes that temporary directory after execution. It is not a MySQL
result and does not run Alembic against SQLite.

```powershell
$reports = 'E:\CYBERNEX_BACKUPS\performance'
New-Item -ItemType Directory -Path $reports -Force | Out-Null
.\.venv\Scripts\python.exe -m app.scripts.benchmark --events 1000 --collectors 2 --reads 10 --output (Join-Path $reports 'sqlite-smoke.json')
```

Choose a fresh filename every run. The script refuses to overwrite an existing report.

## 2. MySQL 8.0 benchmark on a dedicated local schema

Stop the application, collector, detector and reputation worker to reduce machine
contention. Keep MySQL running. Check free local storage. Do not point a load
generator at the application database or a deployed server.

In MySQL Workbench, using your existing authorized administrative connection,
confirm the following schema and user do not already exist. If either exists,
stop and review before continuing.

```sql
SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
WHERE SCHEMA_NAME = 'cybernexbenchmark';
SELECT User, Host FROM mysql.user WHERE User = 'cybernex_benchmark';
```

If both results are empty, run these statements separately. Capture the randomly
generated password privately; never include it in screenshots, Git, or reports.

```sql
CREATE DATABASE cybernexbenchmark CHARACTER SET utf8mb4;
CREATE USER 'cybernex_benchmark'@'localhost' IDENTIFIED BY RANDOM PASSWORD;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES, DROP
ON cybernexbenchmark.* TO 'cybernex_benchmark'@'localhost';
SHOW GRANTS FOR 'cybernex_benchmark'@'localhost';
```

No global privileges, grant option, application schema access or production
configuration changes. The dedicated local schema uses a name without wildcard
characters. The script verifies the exact authenticated account and database,
refuses any nonempty schema, and uses a separate temporary Alembic environment
with the benchmark connection to apply the existing revisions through 0011 (including the event analytics index and derived count table).
It does not invoke the project's operational migration configuration. It leaves
the generated synthetic MySQL data intact for inspection.

Run in an interactive PowerShell terminal (not a redirected password):

```powershell
.\.venv\Scripts\python.exe -m app.scripts.benchmark --mysql --events 100000 --collectors 8 --reads 20 --output (Join-Path $reports 'mysql-100k.json')
```

The password prompt is for the new dedicated benchmark account. If the benchmark
fails, stop, keep its output and inspect the dedicated schema; do not reuse
production credentials, grant more privileges globally, or rerun against an
existing populated schema. There is no automatic database deletion. For another
run, use a new empty benchmark schema by reviewing and explicitly cleaning up
the previous dedicated artifacts first.

## 3. Measurement methodology

- 100,000 synthetic accepted events across eight parallel collector identities;
  50 events maximum per authenticated ingestion batch. Exact accepted and stored
  counts are required. The first batch per collector is replayed; 400 duplicates
  must be skipped without insertions.
- First 12 events per collector are known fixtures for CNX-001 to CNX-008.
  Remaining events mix ordinary authentication, isolated failures, recorded TCP,
  DNS and firewall observations. The first detector run must create exactly
  eight alerts per collector, and the second run zero. Exactly one stored
  threat-match snapshot per collector is required. Evidence and ATT&CK status
  are checked through authenticated API reads.
- A separate read phase samples 11 API endpoints: event explorer, overview,
  event/alert/response/ATT&CK analytics, alert queue, network, file observations,
  alert details and evidence. After a warm-up per endpoint, four bounded
  concurrent requests run with 20 timed samples per endpoint.
- Actual FastAPI HTTP handling and SQLAlchemy storage via in-process HTTPX ASGI
  transport. No listening server, socket, browser, TLS, proxy, WAN or real agent
  overhead is included. No live external provider queries.
- Wall-clock throughput includes event generation and ingestion. Request
  latency includes the ASGI request/response but not client response JSON
  parsing; p95 uses nearest rank. Detection cycle includes all detector rule
  groups plus transaction commits. Ingestion, detection and reads are separate
  phases, not a sustained simultaneous workload.
- Reports give overall data integrity, stored counts, replay results, throughput,
  per-rule/scan-group durations, p50/p95/max and sample counts for each endpoint,
  DB engine version, Python/OS and logical CPU count.
- Local advisory targets: 250 events/s minimum, p95 batch and API reads at
  most 500 ms, and each complete detector cycle at most 30 seconds. These
  are selected initial project budgets, not industry requirements. A failed
  target is reported as REVIEW REQUIRED, not suppressed or mislabeled as a
  data-integrity error. Results vary with hardware, SSD, DB configuration,
  dataset mix, background workloads and sample size.
- No production-scale claim follows from a SQLite smoke or one MySQL run. Further
  work may include index/query tuning, simultaneous workloads, long-duration
  soak testing, host resource measurement, deployed-network tests and failover.

The JSON output contains aggregate synthetic results, not credentials, original
event payloads or actual monitored host information. Keep machine-specific
reports outside the repository until reviewed. Share the aggregate report for
analysis before optimizing or making production-readiness claims.

## 4. MySQL ingestion reliability and rerun after a failed benchmark

A local 100,000-event run encountered MySQL error 1213 (deadlock).
The pre-existing fingerprint lookup used a locking read on a set of potentially
missing values in a shared composite index. This can acquire gap/next-key
locks under REPEATABLE READ; the precise historical lock graph is not known.

The ingestion endpoint now ends the read-only authentication transaction,
locks only the authenticated collector's primary-key row, verifies collector
identity/active state and associated asset, and performs a nonlocking dedup
read after the lock. All application ingestion paths (including IDS import)
use this code. The existing unique collector/fingerprint constraint remains.
MySQL deadlocks and lock wait timeouts (1213/1205) receive at most three total
attempts with rollback and short jittered backoff; unrelated database errors,
disconnects, and ambiguous commits are not automatically retried. The server
isolation setting, schema and database grants do not need to change.

When a benchmark task fails, workers stop scheduling further batches/reads
and drain already-running API calls before propagating the failure and closing
the test engine. In MySQL mode the first collector also submits its identical
first batch twice simultaneously. This must yield one full acceptance and one
full duplicate result. The report's `concurrent_duplicate_replay` records these
50 duplicates for the 100k workload in addition to the normal 400-event
sequential replay. Both overlapping requests are included in batch latency
samples and elapsed ingestion time. SQLite smoke skips this MySQL-specific
probe; it does not establish InnoDB locking behavior.

Run the focused tests before the full suite:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_ingestion_reliability.py tests/test_benchmark.py tests/test_events.py -q
```

Review the old dedicated benchmark schema before cleanup. When it contains
only disposable synthetic artifacts, an authorized administrator may explicitly
drop and recreate **only** `cybernexbenchmark` (not `cybernex_db`), preserving
the separate account and checking its schema-scoped grants. This permanently
deletes the previous synthetic database; retain any needed aggregate reports
first. Then rerun with a fresh report path and the dedicated account.
A successful SQLite test and fault injection are not a successful MySQL
benchmark. Inspect the real MySQL result before making performance claims.


## 5. Event analytics optimization and 100k rerun

The 23 December 2026 local MySQL run of the reliability update at revision
0009 completed 100,000 accepted and stored synthetic events, skipped 450
duplicates (400 sequential + 50 overlapping), and passed integrity validation.
Reported ingestion throughput was 1,524.44 events/sec, batch p95 483.036 ms,
detector cycles 9.822 and 15.621 seconds. Ten read endpoints met the 500 ms
budget, but event analytics p95 was 2,032.734 ms (20 samples). The overall
performance target was REVIEW REQUIRED. These are one machine's measured
baseline results, not a production SLA or a capacity guarantee.

Previously, event analytics read the same event-time window separately for its
timeline, top event groups and channel counts. The revised statement aggregates
the exact filtered window once by calendar bucket, channel, provider and event
ID in a grouped CTE, then derives all three compact result sets in SQL. It
preserves UTC half-open bounds, hour/day bins, zero-fill, provider-qualified
authentication counts, database collation for top-event ordering, and the
existing JSON shape. No cache, sampling, shortened window or lowered target.

Migration 0010 adds the nonunique covering index
`ix_security_events_analytics(event_time, channel, provider, event_id)`.
It retains existing indexes and data. The composite index is intended to
avoid fetching large event payloads for this query; MySQL's optimizer decides
whether to use it. It adds storage and ingestion-maintenance cost, so measure
the entire unchanged workload rather than just the read that was slow.
The benchmark additionally checks event analytics totals, channel counts,
top events and timeline counts against independent database counts.

Prior to the actual operational migration, rerun on the *dedicated* empty
benchmark schema and a fresh output path:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_event_analytics_optimization.py tests/test_analytics.py tests/test_benchmark.py -q
.\.venv\Scripts\python.exe -m app.scripts.benchmark --events 1000 --collectors 8 --reads 10 --output (Join-Path $reports 'sqlite-analytics-optimized.json')
.\.venv\Scripts\python.exe -m app.scripts.benchmark --mysql --events 100000 --collectors 8 --reads 20 --output (Join-Path $reports 'mysql-100k-analytics-optimized.json')
```

Preserve the old report. Reset only the disposable synthetic benchmark schema
after explicit review; the benchmark applies revision 0010 automatically.
Do not apply the operational database migration before validating the isolated
rerun. For operational rollout, take a verified database backup, stop writers
and application workers, verify the migration destination is the operational
schema, apply revision 0010 with the existing restricted migrator, verify
the revision and index, and restart services. Index creation can require disk
space and temporarily affect table access. Downgrade 0010 only removes the
added index. No global MySQL settings or grants need changing.

The optimization is tested using SQLite and MySQL SQL compilation; the actual
MySQL query plan and measured p95 must be verified in the real local rerun.

## 6. Execution-plan diagnosis and exact second-level rollups

At revision 0010, the same local MySQL 100k workload passed integrity checks
and skipped 450 duplicate events. Throughput was 2,303.97 events/sec, batch p95
404.978 ms, detector first/repeat 16.164/11.507 s. Event analytics p95 improved
from 2,032.734 to 1,024.317 ms, but remained above the unchanged 500 ms budget.
The other ten read endpoints passed.

The supplied EXPLAIN ANALYZE captured actual time of approximately 1,176 ms
for the statement, a covering index range scan of 100,000 rows (233 ms to
finish), and initial CTE aggregation finishing around 1,175 ms for 11
grouped rows. Times are inclusive/iterator timings, not components to add.
The later channel/top/union/sort work was negligible in this particular plan.
The execution plan is a separate instrumented run, not the API p95.

Migration 0011 creates the derived `event_second_counts` table, with one
count per UTC second, collector, channel, provider and event ID. Migration
backfills existing evidence and compares its sum to the raw row total. It
uses the source MySQL channel/provider character sets and collations. Stop
all writers for migration/backfill, including old backend instances, so
raw and derived counts cannot diverge. The raw security event records remain
unchanged and are still the source of detection, audit, evidence and reporting.

The ORM flush hook makes accepted raw events and count increments part of
the same transaction, with per-collector keys and a bounded grouped atomic
upsert. A failed insert/flush/commit rolls back the increments. Replayed
duplicate events never reach this hook. The event write path is append-only;
direct SQL/bulk DML bypasses the hook and is unsupported. Do not delete or
update raw evidence outside the service without a coordinated offline
rebuild/verification of the derived table. Any future retention or mutation
feature must explicitly maintain the counts.

The analytics query sums rollups for complete seconds and reads the raw index
for only the two fractional edge intervals. Both sources are read in one
statement, preserving exact half-open UTC bounds, channel/provider semantics,
top ordering, calendar buckets and response shape. No sampling or stale
cache is used. Small or sparse workloads can have nearly one rollup row per
event; high-cardinality/long-window workloads may still be costly. Rollups
add storage and write cost; the complete benchmark must be repeated, including
ingestion and detection, on the same hardware and unchanged budgets.

The benchmark now compares the sum of derived counts to the raw accepted
total and reports `rollup_total` and `rollup_rows` independently of the read
latency measurement. The existing raw-group-based analytics verification
remains enabled. Run focused tests and full regression before rerunning
the dedicated benchmark. Migration 0011 is automatically applied on the
isolated empty schema. Do not migrate the operational database until real
MySQL validation and a verified backup; use an offline migration window.
Downgrade 0011 removes only the derived table; restore the previous analytics
and ingestion code before running an operational schema at revision 0010.
The MySQL 100k numbers after revision 0011 must be measured; the SQLite smoke
and fault-injection tests are not evidence of MySQL performance or production
capacity.

## 7. Verified local MySQL benchmark results

Date: 23 December 2026

- Synthetic security events: 100,000
- Concurrent collectors: 8
- Duplicate events prevented: 450
- Derived rollup rows: 1,088
- Raw and aggregated event counts: 100,000 each
- Ingestion throughput: 2,141.47 events/second
- Batch p95 latency: 395.947 ms
- Event analytics baseline p95: 2,032.734 ms
- Optimized event analytics p95: 23.558 ms
- Event analytics latency reduction: 98.84%
- First detection cycle: 10.079 seconds
- Detection replay cycle: 10.137 seconds
- Backend regression tests: 394 passed
- MySQL integrity validation: PASS
- MySQL local performance targets: ALL MET

The SQLite smoke run passed integrity validation but exceeded
its batch latency target. These results represent a bounded,
synthetic, single-machine MySQL workload and do not constitute
an enterprise production SLA or capacity certification.
