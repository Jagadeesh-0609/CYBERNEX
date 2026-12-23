# Incident management

Incidents are operator-created investigation cases grouping existing detection alerts. They do not generate new alerts or override alert source evidence. Each case has a title, observations, severity, owner, linked alerts, status and attributable action history.

## Workflow

Open Incidents, select New incident, enter title, observations and severity, then select recent alerts or enter existing alert IDs. Alternatively open an alert and select Create incident. Create a case using at least one existing alert. Open the case to review its linked alerts (including the existing individual alert PDF report), add notes, link more alerts, change severity or progress its status. Every action requires a rationale. Administrators can reassign cases to an active administrator or analyst. The creator is the initial owner.

Status: open -> investigating -> resolved -> closed. Resolved or closed cases can be reopened to investigating. Closed cases allow notes and reopening only. Alert status/classification and case status are separate and must be managed independently.

## Permissions and safeguards

- Admin: read/create/manage all cases and assign owners.
- Analyst: read all cases, create cases, manage their own cases; no reassignment.
- Viewer: read-only case and history access, no case creation or mutation.
- One alert belongs to at most one case, and a case supports at most 50 alerts. Case deletion/unlinking is intentionally not offered, preserving investigation references.
- Writes use optimistic version checks, transactional history and unique alert links. Stale writes and invalid transitions return conflicts. Refresh the case before retrying.
- Case detail uses existing alert origin/evidence, never the selected endpoint IP as an invented source. Geolocation continues to be handled by the existing dashboard's IP lookup.
- UI history shows the latest 50 actions. The history API is paginated. Case-level consolidated PDF and automated remediation are not included; existing alert PDF reporting is unchanged.

## API

All endpoints use the existing authenticated API and role checks.

- GET /api/v1/incidents (status, severity, offset, limit)
- POST /api/v1/incidents (title, description, severity, alert_ids)
- GET /api/v1/incidents/{case_id}
- GET /api/v1/incidents/{case_id}/history (offset, limit)
- POST /api/v1/incidents/{case_id}/actions (version, action, note, and the field appropriate to the action)

Actions: note, assign (owner_id), status (status), severity (severity), link (alert_ids).

## Installation and verification

Requires the merged role-management code and Alembic revision 0006. Stop CYBERNEX backend, dashboard, collector and detector before installing; leave MySQL running. Back up the database before applying revision 0007 with the existing migration account. Revision 0007 adds incidents, incident_alerts and incident_activity. No operating-system, network or firewall changes. Do not downgrade after creating cases without a verified backup: downgrade removes the incident tables.

Run backend/tests/test_incidents.py, the complete backend suite, and existing frontend network and report tests. Restart existing services using the existing runbook and verify admin, analyst and viewer access. The package was exercised with an isolated SQLite test database and browser smoke testing; the actual MySQL installation and local role workflow need verification by the operator.
