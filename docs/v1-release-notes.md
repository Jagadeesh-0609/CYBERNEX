# CYBERNEX v1.0.0 — local SOC milestone

Release candidate documentation dated 24 December 2026. Publish the
v1.0.0 Git tag and release only after the final main commit passes the
verification checklist in v1-validation.md.

## Included

- Real Windows security event ingestion, collector registration and
  heartbeat, checkpointed ingestion, local network and file observations.
- Optional scoped Kali Linux journal metadata collector and TLS relay.
- Eight rule families (Windows security activity, imported IDS signatures,
  local IOC matches), alert lifecycle, incidents and analyst workflow.
- Advanced event search, threat intelligence, curated ATT&CK associations,
  PDF evidence reports, notifications and escalation targets.
- Asset/collector inventory, offline network geography, event analytics,
  per-second rollups and operational visibility.
- Retention preview and bounded verified archive copies, database backup
  integrity and restricted isolated restore validation.
- Supervised local stack/collector start-stop and optional limited logon task.
- Authentication/authorization, login abuse protection, API request
  hardening and protected responses, assessed dependency pin.
- Local deployment preflight and committed-source bundle verification.

## Validation baseline

PR #24: 689 backend tests passed, one platform-dependent skip.
PR #23: 41 frontend tests passed; no subsequent frontend source changes.
Point-in-time Python dependency inventory audit returned no known
vulnerabilities after setuptools remediation. Live Windows/Kali evidence,
database count agreement, API readiness/security checks, a verified archive
and isolated backup restoration were demonstrated in the authorized lab.
See v1-validation.md for individual checkpoints and caveats.

## Installation and upgrades

This is a source release for a configured local Windows SOC lab. Schema
revision remains 0012 for the final documentation update. Existing
credentials and data are not included in the source release and must be
managed separately. See v1-operations.md and deployment-packaging.md.
The final source archive is not an offline dependency installer or a
database dump, and its SHA-256 manifest is not a cryptographic signature.

## Limitations and future work

Production TLS/reverse-proxy deployment, scaling, long-term performance,
clean-host deployment, comprehensive vulnerability assessment, Linux
detection content and independent incident response/DR testing are separate
future work. Automated account blocking or containment, archive deletion
and production database overwrite are deliberately not enabled.
