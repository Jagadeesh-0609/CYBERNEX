# CYBERNEX v1 validation record

Recorded checkpoints from the authorized operator's Windows/Kali lab on
24 December 2026. Counts are observations at those checks, not permanently
fixed totals or a benchmark of detection effectiveness.

| Area | Demonstrated result |
| --- | --- |
| Threat hunting / PR 18 (fd079f5) | Windows account creation event searchable; exact event ID, channel and provider shown |
| Retention / PR 19 (a84b43d) | 14,215 raw and 14,215 aggregated; 90-day preview zero eligible; 1-day preview 12,889 eligible; first 1,000-event archive integrity PASS, no rows deleted |
| Backup / PR 20 (da345e6) | MySQL 8.0.46, 19 tables; 4,411,116-byte dump; 14,215 raw and aggregated, zero rollup mismatches; offline integrity, restricted isolated restore, compare and source comparison PASS |
| Supervision / PR 21 (d2ea6b3) | Backend and frontend ready; collector and detector log evidence; controlled frontend process recovery, two launch attempts, unrelated components unchanged; clean stop; limited interactive logon task tested and removed |
| Multi-endpoint / PR 22 (a317a43) | Separate Windows and Kali assets/collectors; authenticated TLS relay and visible Linux journal metadata; authorized CYBERNEX-LAB marker stored and found; raw and aggregate counts matched (23,920 at one snapshot); relay stopped and temporary scoped firewall rule removed |
| Security / PR 23 (0e3809d) | 27 focused tests; 655 backend passed, 1 skipped; 41 frontend passed; direct API readiness 200, unauthorized access 401, oversized login 413, response headers verified; 24,643 raw = aggregate; revision 0012; dashboard access verified |
| Dependency assessment | pip-audit initially reported nine rows, five distinct advisory IDs, for setuptools 65.5.0; updated to 84.1.0, pinned in both requirements files; pip check passed and repeated audit reported no known vulnerabilities for supplied installed Python inventory |
| Packaging / PR 24 (8a6bfd3) | 34 focused tests; 689 backend passed, 1 skipped; layout, local database selectors, dependency pin and executable presence preflight PASS; 187-file source archive built and verified from feature commit 423879a8a172a1515db12452eb982b9a3160914b |

The PR 24 source archive SHA-256 was
87b437eb0071b7a19dac7c0c7ad12b5f3b64460166fdd1aaa3ff9a0e52c414f3.
It is a development artifact, not the final release archive. Build a new
archive from the final reviewed main commit after merging release documentation.

## Reproduce final checks

Run in the configured Windows checkout:

~~~powershell
Set-Location .\backend
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location ..
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs .\frontend\login.test.mjs .\frontend\notifications.test.mjs .\frontend\escalations.test.mjs .\frontend\hunting.test.mjs .\frontend\retention.test.mjs
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py preflight --root .
~~~

The known Starlette test-client deprecation warning remains. The platform
dependent Linux checkpoint lock test is skipped in Windows. Test fixtures
are isolated from the live MySQL database. Do not interpret the frontend
and backend test totals as individual security detections.

After starting the configured stack, observe readiness, real dashboard
login, current evidence and independent collector heartbeat. In MySQL
Workbench, the following read-only checks compare totals and revision:

~~~sql
USE cybernex_db;
SELECT
  (SELECT COUNT(*) FROM security_events) AS raw_events,
  (SELECT COALESCE(SUM(n), 0) FROM event_second_counts) AS aggregated_events;
SELECT version_num FROM alembic_version;
~~~

Counts can grow during collection; check agreement at the same snapshot.
A match is not a row-by-row integrity proof. A point-in-time package audit
does not guarantee that future versions, other ecosystems, the OS or the
entire platform are free of vulnerabilities. The scoped API review was not
an independent penetration test.

## Final release acceptance

After release documentation merge, repeat the tests/preflight, confirm
the working tree is clean, generate and verify a new source ZIP from that
commit, independently record its SHA-256, review source contents before
publishing, then tag that exact commit. Record the final commit, asset hash
and actual verification results in the GitHub release. Do not republish
the earlier feature-branch ZIP as the final tagged artifact.

Unverified: clean-machine deployment, long-running capacity/availability,
formal security certification, broad Linux-specific detection, signed
packages, automated deletion/containment and production network exposure.
