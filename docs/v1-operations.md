# Local operations and demonstration runbook

## Prerequisites

- A configured Windows 11 development machine and authorized local administrator access for reading Security event logs.
- Existing MySQL 8 schema, least-privileged application DB credentials, migration credentials kept separately, and Alembic revision 0005 for this milestone.
- Python 3.11 virtual environment with the project's `backend/requirements.txt`; Node.js 22 or 24; an existing authorized CYBERNEX user.
- An active registered collector with its issued authentication material and checkpoint storage.

Use the original project bootstrap/reference documentation for provisioning accounts, database roles and secrets before following this runbook. This runbook starts a configured installation; it does not create privileged accounts or replace database settings.

## Start

Open a separate PowerShell terminal for each process and start only one of each. Adjust the checkout path when needed.

**1. Backend**

```powershell
Set-Location E:\CYBERNEX\backend
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start-dev.ps1
```

Expect database/JWT preflight and Uvicorn on `127.0.0.1:8001`. Do not share preflight secrets or API credentials. Use Swagger at `http://127.0.0.1:8001/docs`.

**2. Windows collector** — run the PowerShell window as Administrator when collecting Security logs.

```powershell
Set-Location E:\CYBERNEX
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\collectors\windows\collector.ps1 -CollectorId 7
```

Replace 7 with the active collector's ID if different. Use the existing Windows identity corresponding to protected credential storage. Expect `Heartbeat: online` and accepted/duplicate counts or no new events. Security access errors are not successful ingestion.

**3. Detection worker**

```powershell
Set-Location E:\CYBERNEX\backend
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-detection.ps1 -Watch
```

Expect status for CNX-001 through CNX-006 each cycle. A created count of zero can be correct. A first run may inspect historical events. Do not start more than one detector.

**4. Dashboard**

```powershell
Set-Location E:\CYBERNEX
node .\frontend\server.mjs
```

Open the exact numeric URL `http://127.0.0.1:5173/`, sign in and use the current account. A working page does not guarantee collection or detection is healthy.

## Stop

1. Stop collector using Ctrl+C in its own terminal.
2. Stop detection worker using Ctrl+C.
3. Stop Node console and FastAPI using Ctrl+C when finished.

Keep MySQL running if needed for the next session. Stopping the collector can make its status stale after the health interval; stored events and alerts remain available.

## Demonstrate using existing recorded evidence

1. Open Overview and explain actual collector health, stored security events, and alert queue. If collection is stopped, describe the stale state accurately.
2. Explore the Events page and select an event to inspect the host, recorded time and source scope. A missing source is legitimate.
3. Open the Alerts page. Review a previously detected alert, its source provenance, event evidence and severity. Show a resolved investigation and its history; no new test account is required.
4. Download the current per-alert PDF and inspect the actual evidence, observations and recommended mitigations. Do not distribute confidential reports without approval.
5. Open Analytics to demonstrate actual status and response metrics. Explain that MTTA/MTTR reflect test workflow timing, not production performance.
6. Open Network Atlas to show the configured endpoint site and collector association. The endpoint location is an assigned site, not an attacker location.
7. Run or show the isolated source-IP integration results. Distinguish test fixtures from live remote security activity.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Dashboard unreachable | Node terminal and exact loopback URL |
| API unavailable or HTTP 503 | MySQL service, backend preflight, backend error log |
| Collector heartbeat online but Security errors | Elevated PowerShell and access to Security log; do not weaken Windows policy |
| No new alerts | Detector process, stored event types, configured threshold, backlog and UTC event time |
| Source IP not recorded | Trigger event evidence. Local activity may lack a remote address |
| Missing public location | Bundled lookup availability and IP scope; never fabricate an estimate |
| HTTP 401 | Sign in again with a valid account |
| HTTP 403 | Check the user's role or alert ownership |
| HTTP 409 on alert action | Reopen alert details; compare history and current version before retrying |
| PDF export inconsistency | Refresh alert and retry after ongoing edits finish |

Never open firewall ports or change security policy simply to populate a demonstration. For test coverage use automated isolated fixtures.

## Backup and maintenance

Take and retain a protected database backup before migrations or destructive administrative changes; verify the exact target schema and backup restoration plan. Stop the appropriate application processes before changing code. For file-installed upgrades, retain the named external backups and review changes.txt before rolling back. Rolling back source code does not roll back database schema or remove data. Do not downgrade migration 0005 just to undo a frontend change; its downgrade drops workflow data.

The runtime is a local demonstration environment. Keep backend and frontend bound to loopback and avoid committing `.env`, protected credentials, database exports, local logs, private reports, checkpoint directories or virtual environments.
