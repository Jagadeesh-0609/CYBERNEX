# CYBERNEX v1 local operations and demo

## Prerequisites and setup

Use a trusted checkout on the authorized Windows host. The verified lab
uses Python 3.11.9, Node 24, MySQL 8.0.46 and PowerShell 5.1.
Keep local database/app/migration credentials separate. The normal
application schema/account are cybernex_db and cybernex_app, using loopback
port 3306. Alembic revision is 0012. Provision database tables, credentials,
registered user and collector through the existing setup procedures before
running. The source archive does not provision these or include live data.
Review historical bootstrap instructions in Git or README.pre-v1.md, if
present, against this current runbook.

The current backend requirements are version-pinned. For a fresh
virtual environment, install the reviewed lock file, check installed versions,
run dependency audit and tests, and configure the existing private credential
mechanism before startup. Do not copy production secrets into Git.

## Start configured local services

Before starting, stop existing manually launched copies and confirm
MySQL is running. Normal PowerShell from the checkout:

~~~powershell
Get-Service MySQL80
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py preflight --root .
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode run -Profile stack
~~~

Use a second normal terminal:

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile stack
Invoke-RestMethod http://127.0.0.1:8001/api/v1/health/ready
~~~

Open http://127.0.0.1:5173/ and sign in privately. The backend and frontend
are HTTP-probed; a running_unverified detector still requires log/evidence
review. Do not bind endpoints publicly.

In a separate elevated PowerShell terminal, using the same Windows account,
launch the collector with your existing active ID. The example ID 7 is the
operator's validated registration, not a universal default:

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode run -Profile collector -CollectorId 7 -NetworkMonitoring
~~~

Omit NetworkMonitoring unless authorized. Poll collector status and verify
heartbeat and actual accepted events in the dashboard. For the optional Kali
collector, use multi-endpoint-validation.md; verify the private peer, scoped
firewall exception, certificate fingerprint and dedicated key. Remove the
temporary firewall rule and stop the relay after lab validation. Do not reuse
the Windows collector key.

## Demonstration sequence

1. Start services and Windows collector; wait for online heartbeat.
2. On Overview show real event totals and asset/collector coverage, and the
   latest alerts. Do not interpret stale/offline endpoints as a software bug.
3. Open Threat hunting with a real time range, preset or Windows event filter;
   use the correct Linux/Journal channel and systemd-journal provider for
   previously retained authorized journal evidence.
4. Open an existing alert, its original event evidence, ATT&CK association
   if available, and analyst activity. Show the PDF without exposing sensitive
   identifiers. Open an incident or notifications list to demonstrate workflow.
5. Open Analytics or ATT&CK coverage, optionally show Retention preview.
   Preview does not delete anything or save a retention policy.

Use existing evidence for the demo. Do not create destructive events,
clear system logs, or attack an external system to populate screenshots.
Record only the browser window; avoid capturing login, credentials, shell
history, sensitive database rows, API keys, host/user identifiers or precise
addresses. Redact private information before public sharing.

## Stop services

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode stop -Profile collector
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile collector
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode stop -Profile stack
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile stack
~~~

Poll until inactive; do not use indiscriminate process termination. Keep MySQL
running unless separately authorized. Stop any optional reputation worker
or Linux relay/collector manually. See service-collector-automation.md.

## Maintenance

- Retention: consult event-retention-archival.md for preview, bounded copy,
  manifest continuation and integrity verification. No deletion is enabled.
- Database: consult database-backup-restore.md for source backup, offline
  verification and isolated restore; keep dump files access-controlled.
- Release: consult deployment-packaging.md for source archive, SHA-256
  manifest, preflight and verification. Test the intended committed revision.
- Troubleshooting: check MySQL service and readiness, supervisor status,
  then its bounded private logs. Verify correct asset/collector registration,
  time window, exact channel/provider, privileges and available journal
  metadata before assuming event ingestion failed. Do not share raw logs
  or credentials in a public issue.
