# CYBERNEX

**A local Security Operations Center (SOC) platform for live endpoint monitoring, detection and incident investigation.**

CYBERNEX collects real security telemetry, generates evidence-linked alerts, and supports investigation from a browser-based analyst console. Built as a security engineering project for an authorized Windows and Kali Linux lab, it focuses on traceable evidence rather than simulated dashboard metrics.

## Capabilities

| Area | Functionality |
| --- | --- |
| Collection | Windows System and Security events, TCP connection and SHA-256 file observations; optional Kali Linux journal metadata through a scoped TLS relay |
| Detection | Eight registered rules covering Windows security activity, imported Suricata IDS alerts and IOC matches |
| Investigation | Event explorer, threat hunting, alert evidence, analyst assignment, status history, incidents, PDF evidence reports |
| Intelligence | Local IP/domain/SHA-256 indicators, opt-in external reputation checks, versioned ATT&CK rule associations |
| Visibility | Asset inventory, collector heartbeats, endpoint atlas, registration topology, local country estimates and security analytics |
| Operations | Notifications, escalation targets, event retention preview and verified archive copies, isolated database restore validation, supervised local processes |
| Access and protection | JWT authentication, role-based authorization, login throttling, collector-scoped credentials, API request bounds, response protections and audit history |
| Release | Reviewed dependency pins, configuration preflight, committed-source ZIP packaging and SHA-256 verification |

## Architecture

~~~mermaid
flowchart LR
    W["Windows endpoint"] --> C["PowerShell collector"]
    L["Kali journal metadata"] --> T["Scoped lab TLS relay"]
    C --> API["FastAPI loopback API"]
    T --> API
    API --> DB[("MySQL 8")]
    D["Detection worker"] --> DB
    U["Authorized analyst"] --> F["Node.js dashboard"]
    F --> API
    F --> G["Offline IP / city reference data"]
    F --> P["Evidence PDF"]
~~~

The Linux collector is an optional private-lab telemetry path, not a Linux attack-detection engine. Network geolocation is an approximate country estimate; assigned sites are analyst annotations, not device tracking.

## Stack

Python 3.11, FastAPI, Uvicorn, SQLAlchemy, Alembic, MySQL 8, pytest, Windows PowerShell, Node.js and browser JavaScript/CSS. Alembic schema revision: **0012**.

The frontend uses locally bundled assets; no npm installation is needed for the existing Node server. External threat reputation integrations are disabled by default and require explicit operator consent.

## Run a configured local installation

Prerequisites: compatible Windows system, Python virtual environment with reviewed dependencies, Node, MySQL and existing database/application credentials and schema. Fresh-machine provisioning is a separate operator task; the source package does not contain a database or credentials.

From a normal PowerShell terminal at the repository root:

~~~powershell
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py preflight --root .
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode run -Profile stack
~~~

From a separate normal terminal:

~~~powershell
Invoke-RestMethod http://127.0.0.1:8001/api/v1/health/ready
~~~

Open the [local dashboard](http://127.0.0.1:5173/) or [API documentation](http://127.0.0.1:8001/docs). To collect live Windows evidence, use the separately elevated collector profile with your own registered ID, following the [operations runbook](docs/v1-operations.md). The Kali relay is opt-in; follow its separate lab guide.

## Validation

The 24 December 2026 Windows development baseline (PR #24, merge 8a6bfd3) passed **689 backend tests (1 platform-dependent skip)** and **41 frontend tests** (latest frontend run at PR #23; frontend unchanged in PR #24). Live Windows and Linux journal collection, authenticated dashboard access, verified archive copying, isolated database restore, targeted API protections and committed-source deployment verification were exercised. See the [validation evidence](docs/v1-validation.md) for exact checkpoints and limitations.

## Documentation

- [System architecture and trust boundaries](docs/v1-architecture.md)
- [Local operations and demonstration runbook](docs/v1-operations.md)
- [Validation record](docs/v1-validation.md)
- [v1.0.0 release notes](docs/v1-release-notes.md)
- [Threat hunting](docs/threat-hunting.md)
- [ATT&CK associations](docs/attack-mapping.md)
- [Threat reputation and audit](docs/advanced-threat-intelligence.md)
- [Retention and archival](docs/event-retention-archival.md)
- [Database backup and restore](docs/database-backup-restore.md)
- [Service and collector automation](docs/service-collector-automation.md)
- [Multi-endpoint lab validation](docs/multi-endpoint-validation.md)
- [Security assessment](docs/security-assessment.md)
- [Deployment packaging](docs/deployment-packaging.md)
- [Dashboard usage and data credits](frontend/README.md)

## Scope and responsible use

Use only authorized endpoints and retain the loopback/private-lab boundaries. CYBERNEX is a tested educational/local SOC implementation, not a certified production SIEM, endpoint protection product, or automated containment system. Alerts indicate review-worthy evidence, not proof of compromise. No blanket guarantee of security, availability, scale or detection effectiveness is claimed.

Do not commit passwords, API keys, certificates' private keys, database exports, raw event archives, screenshots with private identifiers, or identifiable reports. Review committed contents and the release archive before publication. Historical setup instructions remain in Git history (and in README.pre-v1.md if already present).

## Credits

IP country data by [DB-IP](https://db-ip.com/) (CC BY 4.0), city information from GeoNames, geographic reference data from Natural Earth and world-atlas. Third-party license notices and dashboard asset attributions are retained under frontend/. Refer to the dashboard guide.
