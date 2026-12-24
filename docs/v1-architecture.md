# CYBERNEX v1 architecture and trust boundaries

## Components and evidence flow

| Component | Role | Boundary |
| --- | --- | --- |
| Windows collector | Collects authorized local System/Security events; optional TCP and file telemetry | Separate elevated operator profile when Security channel requires it; existing scoped collector key |
| Linux journal collector | Reads limited visible systemd journal metadata and forwards events through TLS relay | Non-root authorized private Kali VM; dedicated key, pinned certificate and exact peer |
| TLS relay | Forwards heartbeat and Linux journal batch requests only | Optional single private VMware interface and peer; no arbitrary proxy or public listener |
| FastAPI | Validates collection, authorizes analyst/admin requests and maintains application records | 127.0.0.1:8001; application database credentials, JWT and collector identity are separate |
| MySQL | Stores evidence, rollups, alerts, incidents, indicators, workflow and audit records | Local application schema and account; migration and isolated restore privileges are separate |
| Detector | Evaluation of registered rule families, deduplication and alert creation | Local worker; no autonomous account changes or containment |
| Node dashboard | Local API proxy, visualization, investigation and evidence PDF generation | 127.0.0.1:5173; role enforcement also occurs in backend |
| Operator utilities | Preview/copy archive, validate backup and isolated restore, supervise local processes, build source ZIP | Explicit local authorization; no remote control or automated deletion |

The read-only health endpoints distinguish service liveness and database
readiness. Startup uses the supervisor for the existing backend, frontend
and detector; collector supervision is a separate elevated profile.
The optional Linux relay is manually operated, not part of the default
stack. Local browser annotations and offline geographic reference data
do not represent real-time GPS or inferred attack routes.

## Rule catalogue

| Rule | Evidence or detection family |
| --- | --- |
| CNX-001 | Repeated Windows failed logons (4625) |
| CNX-002 | Matching remote/network successful logon after repeated failures (4624/4625) |
| CNX-003 | Windows user account creation (4720) |
| CNX-004 | Windows user account deletion (4726) |
| CNX-005 | Windows account lockout (4740) |
| CNX-006 | Windows security audit log clearance (1102) |
| CNX-007 | Imported Suricata IDS signature alert |
| CNX-008 | Local threat-indicator match (supported IP/domain/hash evidence) |

ATT&CK associations are curated rule-level candidates or context, not a
classification of every event or a validated technique-coverage percentage.
CNX-007 and CNX-008 are unmapped by default. Linux journal metadata and
network connections are observation types; do not claim Linux-specific
detections or malicious intent merely from ingestion.

## Data protection and controls

Authentication, role enforcement and collector scope are application controls.
Login throttling and direct API request bounds reduce abuse exposure without
guaranteeing denial-of-service resistance. Response protections and reduced
validation-error output avoid unnecessary request reflection. The database
schema is Alembic 0012. Credentials are provisioned locally and excluded
from intended source packaging; operators must review committed content for
secrets. Temporary certificates, archives, backups and runtime state stay
outside Git. File SHA-256 observations do not prove file execution.

Retention is preview and verified copy only. Database backup is a separate
operation; recovery validation targets a newly prepared isolated restoration
schema with a restricted account rather than replacing the application
database. Hashes provide byte-integrity checks, not signatures or encryption.

External reputation providers are opt-in with explicit consent per public
indicator. Cached results are historical context, not verdicts. Local country
estimates and the asset atlas must not be treated as identity or exact location.

## Limits

This is a local lab design. It does not provide high availability, a
production reverse proxy, Internet-facing administration, endpoint isolation,
universal detection, SOC compliance certification or a formal security
audit. Production hardening, resource limits under load, long-duration
monitoring and independent recovery testing remain separate engineering tasks.
