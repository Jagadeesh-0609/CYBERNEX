# Validation record — 23 December 2026

## Regression results

| Suite | Passed | Failed | Scope |
| --- | ---: | ---: | --- |
| Backend pytest | 226 | 0 | Isolated fixtures; API, ingestion, rules, workflow, analytics and source integration |
| Frontend network/report Node tests | 14 | 0 | Offline source scope/country, lookups, PDF generation, role checks and readable rule titles |
| Total | 240 | 0 | Test cases, not a coverage percentage |

Backend result: 226 passed, 1 warning in 44.09 seconds on Windows, Python 3.11.9, pytest 9.2.0. The warning is an existing Starlette TestClient/httpx deprecation. The frontend run reported 14 passed and 0 failed in approximately 0.76 seconds. Times are from local development runs, not throughput or production response benchmarks.

A prior regression failed because a test used `key_headers` instead of its declared `key_header`. The test-only variable name was corrected; the individual ingestion-to-alert replay test and the complete suite then passed.

## Live local validation

| Area | Result | Evidence |
| --- | --- | --- |
| Database migration | Pass | Alembic upgraded 0004 to 0005; schema check reported no new operations |
| Event collection | Pass | System events ingested; Security log ingestion succeeded when collector ran in elevated PowerShell |
| Alert generation | Pass | Controlled disabled test account creation/deletion produced Windows 4720/4726 and CNX-003/CNX-004 in MySQL |
| Source handling for local events | Pass | Account activity alerts correctly displayed unrecorded origin instead of inventing a location |
| Analyst lifecycle | Pass | CNX-003 was acknowledged, assigned, investigated, noted and resolved; versioned action history was present |
| Response analytics | Pass | One acknowledgement and resolution sample; values 1,815.433 s and 2,725.168 s resulted from the controlled test workflow |
| PDF reporting | Pass | A three-page version-4 report was generated from the resolved live test alert, including evidence, notes and recommendations |
| Dashboard | User verified | Overview, alert queue, review panel and analytics checked after presentation refinement |
| Live remote IP detection | Pending | Existing queried IP-bearing authentication events were successful loopback events; no remote-source alert was observed |
| Large-volume/multi-user load and production security review | Not performed | Scope is local development |

The account was removed as part of the authorized local test. The detection was real and expected; it was not evidence of a malicious breach.

## Isolated source-IP and PDF integration

The two parameterized tests in `backend/tests/test_source_ip_integration.py` use an isolated SQLite test fixture, the rule engine, alert list/detail/evidence APIs, existing Node lookup and PDF generation. They do not transmit logon attempts or insert demonstrations into the configured MySQL database.

| Input fixture | Expected result | Observed |
| --- | --- | --- |
| IPv4-mapped IPv6 private address | Normalized private IP; no country; PDF includes source and scope | Pass |
| Public example address | Bundled database returns country estimate; PDF includes source and country | Pass |

These tests verify integration with recorded source data; they do not establish that a live remote attack occurred. A public address used in a fixture is not an observed attacker.

## Repeatable tests

```powershell
Set-Location .\backend
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location ..
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs
```

The test suite uses isolated fixtures; the live collector need not run. Inspect test configuration before executing unfamiliar tests. Do not clear the Windows Security log, trigger account lockout, weaken firewall settings or expose authentication services to produce demonstration alerts.

## Evidence handling

Keep actual PDFs, database backups, screenshots containing identities or IP addresses, and raw event exports private. Public GitHub documentation should describe aggregate results and controlled test observations without publishing personal data or credentials. This validation record is a development test summary, not an independent certification or security audit.
