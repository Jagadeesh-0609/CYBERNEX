# Advanced threat intelligence: optional reputation enrichment and IOC audit

This update builds on the local IOC watchlist (migration 0008). Migration 0009
adds reputation policies, a lookup-attempt ledger, and an append-only application
audit trail. No existing alert, indicator, event or account is deleted. No Windows,
VMware, firewall or audit configuration is changed.

## Provider integration

- VirusTotal v3: GET IP address or DNS domain report. Stores minimal aggregate
  analysis counts and optional analysis timestamp, not raw responses.
- AbuseIPDB v2: GET check for public IP addresses, with a 30-day reporting window.
  Stores abuse confidence and total reports. No comments or reporter identities.
- Uses HTTPS with certificate validation, no redirects, fixed provider endpoints
  and API keys in request headers. No files are uploaded and no IP is contacted.
- Provider access is off by default. An admin must explicitly approve each
  active indicator for each provider separately, attesting that it is public,
  non-confidential and authorized for disclosure. Revoking approval or
  deactivating an indicator stops new scheduled requests; an already dispatched
  request cannot be recalled. Reactivation requires new approval.
- Private, reserved, loopback, link-local and other non-global IPs, and
  special-use domain names, are excluded. Domain syntax alone does not establish
  that a name is safe to share. Never approve internal or sensitive names.
- External providers receive approved indicators. VirusTotal can add queried
  values to its shared dataset. Review terms, acceptable use, account quotas
  and permission before enabling either provider. Its public API is intended
  for restricted noncommercial use; an academic project is not automatically
  exempt from its terms. Use a suitable licensed account or leave it disabled.
- No API key is stored in the application database, browser, PDF, repository or
  worker logs. The optional launcher prompts securely and passes process-scoped
  variables to the worker, restoring the prior process environment on exit.
  The worker reuses the existing application database credential.

Official documentation:
- https://docs.virustotal.com/reference/ip-info
- https://docs.virustotal.com/reference/domain-info
- https://docs.virustotal.com/reference/public-vs-premium-api
- https://docs.abuseipdb.com/#check-endpoint

## Automatic worker and evidence

Run the optional worker separately from existing event ingestion and detection:
```powershell
Set-Location E:\CYBERNEX\backend
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-reputation.ps1 -VirusTotal -AbuseIPDB -Watch
```
Use just one provider flag when appropriate. Do not paste secrets into chat,
Git, or screenshots. Ctrl+C stops the worker. Only approved, active indicators
are refreshed. Idle without eligible work is normal. Successful cache lifetime
is 24 hours; a conservative local cap permits at most 30 reservations per
provider per rolling 24 hours, spaced at least 60 seconds apart. Account-wide
limits may be lower or consumed elsewhere. Rate limiting and authentication/plan
errors cause a provider-wide 24-hour pause; transient errors retry after an
hour. Check UI status and provider account before retrying. A worker interrupted
during an attempt can leave a reservation, which remains in effect up to 24
hours. Use one worker process in the normal deployment.

The Threat intelligence detail form provides separate admin consent and
revoke controls, latest attempt, cached results and chronological change
history. Analyst and Viewer retain read-only access to the records. IP lookup
shows available cached data without making provider calls. CNX-008 can
snapshot fresh cached evidence at detection; no external request is made
inside the detector and existing alert snapshots are not rewritten. PDF
reports display provider results as contextual evidence, not proof of an
attack. The operator's confidence remains separate from provider scores.
No automated blocking, provider feed download, or automatic verdict is added.

## Audit

New indicator creation/import, activation/deactivation and provider
approval/revocation append actor, time, action and before/after state records.
Existing indicators receive a baseline snapshot during migration, not fabricated
past activity. Earlier changes cannot be reconstructed. Provider request
attempts/results are retained separately. No application edit/delete endpoint
exists for the audit history, but this is not a cryptographically tamper-proof
ledger against database administrators.

## Installation and validation

Use the reviewed update on feature/advanced-threat-intelligence after merging
the previous threat-intelligence change. Back up MySQL outside the repository,
stop CYBERNEX processes, verify Alembic 0008, apply 0009, and restart. Migration
adds threat_indicator_audit, threat_reputation_policies and
threat_reputation_checks. Downgrade would lose this new data; do not use it as
a casual rollback.

```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_reputation.py -v
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location E:\CYBERNEX
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs
```

Build-time verification: 30 focused / 307 total backend tests, 17 frontend
tests, isolated browser smoke test. Provider HTTP responses are mocked in the
automated tests. Real provider account connectivity is not established there.

For live validation, use an explicitly authorized public non-confidential
indicator (for example, 8.8.8.8 only if it is approved for disclosure); label it
as a controlled lookup test, not malicious. Start the worker with your own
eligible account keys, approve each provider in indicator details, reopen the
details after the worker runs, and check actual response status, timestamp,
provider evidence, audit and cached IP inspection. A reserved documentation
address such as 192.0.2.45 must be ineligible for external checking. Deactivate
the test entry after validation. Do not manufacture live alerts or connect to
suspected malicious endpoints. If provider access is unavailable the local
SOC remains functional; record the live check as pending.

File-hash telemetry, file reputation lookup, and production-scale performance
validation are separate follow-up milestones.
