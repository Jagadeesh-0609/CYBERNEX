# CYBERNEX

**A local Security Operations Center (SOC) platform for Windows security monitoring and incident investigation.**

CYBERNEX ingests real Windows event records, detects defined security activity, organizes alerts into an analyst workflow and exports evidence-based PDF reports. It is designed as a practical security engineering project that can be demonstrated on a configured local Windows installation.

## Platform capabilities

| Area | Capability |
| --- | --- |
| Collection | Windows System and Security channels, collector registration, heartbeat, checkpointed ingestion and duplicate handling |
| Detection | Six Windows authentication, account lifecycle and audit activity rules |
| Alert operations | Evidence retrieval, severity, analyst ownership, acknowledgement, investigation, resolution and versioned activity history |
| Security analytics | Event volume, channel and event distribution, outstanding alerts, collector health, MTTA, MTTR and analyst activity |
| Network visibility | Endpoint atlas, registered collector topology, source IP extraction and offline country/scope estimates |
| Reporting | Downloadable, per-alert PDF evidence reports with potential attack categories, analyst notes and suggested mitigations |
| Access control | JWT-authenticated local API and role-based access for administrators, analysts and viewers |

## Architecture

```mermaid
flowchart LR
    W["Windows event logs<br/>System + Security"] --> C["PowerShell collector"]
    C -->|"Authenticated batches + heartbeat"| A["FastAPI"]
    A --> D[("MySQL 8")]
    D --> R["Detection worker<br/>CNX-001 to CNX-006"]
    R --> D
    U["SOC analyst"] --> F["Node.js dashboard<br/>HTML / CSS / JS"]
    F -->|"Bearer-authenticated API"| A
    F --> G["Offline IP country / scope"]
    F --> P["Alert PDF export"]
```

The collector records evidence; the detection worker creates alerts; the dashboard reads alert data and lets authorized analysts investigate. The collector and detection worker run independently of the UI. No source IP, location or attack is invented to populate a chart.

## Technology stack

- Python 3.11, FastAPI, Uvicorn, SQLAlchemy, PyMySQL and Alembic.
- MySQL 8 for configured local runtime; isolated SQLite fixtures for automated backend testing.
- Windows PowerShell event collector and foreground detection worker.
- Node.js 22/24 and standard browser modules; the frontend does not require an npm installation.
- Offline IPv4/IPv6 country data, local city lookup, geographic atlas and browser-generated PDF output.

## Run a configured development installation

The steps below assume the database, application credentials, Python virtual environment and at least one active collector have already been provisioned. For installation/bootstrap details use the existing project setup documentation. See [operations](docs/v1-operations.md) for prerequisites, start/stop order and troubleshooting.

Start one process per terminal, from the checkout on Windows. Keep the configured application and migration credentials separate.

| Component | Command |
| --- | --- |
| Backend (from `backend`) | `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start-dev.ps1` |
| Collector (from repo root, elevated for Security logs) | `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\collectors\windows\collector.ps1 -CollectorId 7` |
| Detector (from `backend`) | `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-detection.ps1 -Watch` |
| Dashboard (from repo root) | `node .\frontend\server.mjs` |

Use the active collector ID issued for your installation; 7 is the example exercised during development. Keep the services bound to loopback. Open the [dashboard](http://127.0.0.1:5173/) or [API documentation](http://127.0.0.1:8001/docs).

## Detection coverage

| ID | Windows evidence | Default severity |
| --- | --- | --- |
| CNX-001 | Repeated failed logons (4625) | Medium |
| CNX-002 | Matching network/remote successful logon after repeated failures (4624, 4625) | High |
| CNX-003 | User account creation (4720) | Medium |
| CNX-004 | User account deletion (4726) | Medium |
| CNX-005 | Account lockout (4740) | Medium |
| CNX-006 | Security audit log clearance (1102) | Critical |

These are review signals, not proof of an attack. The application does not automatically disable accounts, change firewall rules or clear audit logs.

## Verification

From the repository root, use the existing virtual environment:

```powershell
Set-Location .\backend
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location ..
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs
```

Latest development regression (23 December 2026): **226 backend tests passed, 14 frontend tests passed**, one known test-client deprecation warning. Live local event ingestion, account creation/deletion alert generation, acknowledgement, ownership, investigation, resolution, analytics and PDF export were exercised. Automatic IP extraction, offline country/scope estimation and reporting were verified in isolated integration tests; live remote-IP alert validation remains outstanding. See the [validation record](docs/v1-validation.md) for evidence and limitations.

## Documentation

- [System architecture and trust boundaries](docs/v1-architecture.md)
- [Local operations and demonstration runbook](docs/v1-operations.md)
- [Validation record](docs/v1-validation.md)
- [Release notes for the v1.0.0 milestone](docs/v1-release-notes.md)
- [Detection rule details](docs/CNX-001.md), [CNX-002](docs/CNX-002.md), [CNX-003–006](docs/CNX-003-006.md)
- [Alert lifecycle](docs/alert-lifecycle.md) and [security analytics](docs/security-analytics.md)
- [Dashboard guide and data credits](frontend/README.md)
- [PDF reporting](docs/alert-reporting.md) and [dashboard refinement](docs/dashboard-finalization.md)

## Scope and responsible use

CYBERNEX is a local-development SOC/Windows detection project, not a production SIEM or an endpoint protection product. It does not monitor arbitrary Internet traffic, identify people from IP addresses, guarantee delivery, or provide automated containment. Country estimates use offline data and can be inaccurate. Private/loopback addresses receive network scope, not fabricated geography. Endpoint sites are analyst-assigned city annotations, not device tracking.

Use only authorized systems, preserve logs and restrict access to raw events and confidential reports. Never commit credentials, collector keys, database exports, identifiable reports or logs. Production deployment, scaling, service supervision, TLS and stronger operational hardening need separate design and validation.

## Credits

IP country data by [DB-IP](https://db-ip.com/) (CC BY 4.0), city information from GeoNames, geographic reference data from Natural Earth and world-atlas. The dashboard retains third-party license notices and attributions in `frontend/`. See the dashboard guide for details.

## Previous setup reference

The [previous project README](README.pre-v1.md) is preserved verbatim for bootstrap reference. Use the v1 operations runbook for current startup and validation instructions. Review historical instructions before using them.
