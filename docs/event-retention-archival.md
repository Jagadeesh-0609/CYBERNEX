# Event retention and verified archival copies

This milestone implements a **read-only retention preview and local, verified archive copies**. It does not implement physical retention enforcement, deletion, storage reclamation, automatic scheduling, or live restore. The existing event model intentionally forbids ORM mutation/deletion; historical detectors, deduplication, alert evidence IDs, and exact event rollups depend on online raw events. Removing them prematurely could cause missing evidence, changed detection semantics, duplicate re-ingestion, or inaccurate analytics. Retain all online rows until backup/restore has been demonstrated and a separate evidence-preserving purge design is approved.

## Administration console

Sign in as an administrator and open Administration → Retention. The default age is 90 days; preview accepts 1–3650 elapsed days. It is an ad-hoc target, not a persisted policy. The cutoff is current UTC minus the selected elapsed age; **both event_time and received_at must be strictly older**. Recently received backdated events remain deferred. The preview reports raw and aggregate totals, eligible copy candidates, deferred recent receipts, and oldest/newest event timestamps. Count parity is a useful check but is not exhaustive per-bucket verification.

The admin-only GET `/api/v1/retention/preview?days=90` returns summary metadata only (no raw payloads). Analyst/viewer accounts cannot use this endpoint. There is no remote export, filesystem browsing, deletion or restore API.

## Local archive operations (Windows)

Use the existing application database credential, not the migration/root account. The wrapper loads the normal DPAPI credential when no app password is already set in the process, and restores the environment afterwards. Run from the backend directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-retention.ps1 -Mode preview -Days 90
```

Stop application writers (collectors, detectors and the API) for a controlled copy; leave MySQL running. Use a protected, local destination outside the Git repository. The export flag explicitly authorizes a copy of sensitive stored telemetry:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-retention.ps1 -Mode export -Days 1 -Limit 10000 -OutputDirectory "E:\CYBERNEX_BACKUPS\retention" -ConfirmCopy
```

The one-day value above is a local validation example, not a new production retention target. If there are no eligible events, no archive is created. Do not inject or backdate live records to create a test. If fewer records are needed, set a smaller limit. Each run copies at most 100,000 rows (default 10,000) and at most 512 MiB of uncompressed event data. A run whose size limit would be exceeded stops without publishing an archive. New archive filenames use a timestamp and random identifier; existing files are not overwritten. Use a filesystem that supports safe same-directory publication.

Offline verification requires no database credential or connection. Pass the exact ZIP path reported by a successful export:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-retention.ps1 -Mode verify -Archive "E:\CYBERNEX_BACKUPS\retention\<exact archive filename>.zip"
```

## Format and batch continuation

Each ZIP contains only `events.ndjson` and `manifest.json`. Rows preserve original database IDs, collector and registered asset IDs, fingerprints, event IDs, record IDs, computer, channel, provider, level, precise UTC event and receipt timestamps, and all original recorded event data. The manifest identifies the format, cutoff, ID bounds, candidate/archived counts, first/last ID, uncompressed byte count, SHA-256 over the canonical event stream and the next continuation position. No collector token or account credentials are retrieved from identity tables. Stored event payloads themselves may contain sensitive information.

Export reads bounded batches ordered by original ID, captures a maximum stored ID watermark, writes to a temporary file, verifies the archive and publishes it only after successful read-back. No database rows are updated, deleted, or inserted. For a partial archive (manifest `next_after_id` is non-null), continue with the same `-CutoffUtc`, `-ThroughId`, and `-AfterId` from that manifest, a new local output file and `-ConfirmCopy`. A new search/age resets the scope. The watermark is not a formal cross-request snapshot: concurrent late commits or out-of-band database modifications can affect selection, so use a controlled writer-free maintenance window. Archives are evidence copies, not a full system backup; asset/collector configuration, alerts, users, and other tables are not included.

The offline verifier validates entry names, manifest schema, row schema, canonical serialization, increasing IDs, eligibility bounds, counts, size limits and SHA-256 integrity while streaming, without extracting any files or connecting to MySQL. Hashes detect accidental or unrecomputed tampering, not an adversary who can rewrite and rehash the archive. The archive is not signed, encrypted, or immutable. Keep it on an access-controlled and, if available, encrypted volume; do not commit, upload or share raw archive data.

## Validation

Automated tests cover exact age boundaries, late receipts, role checks, empty inventory, original event and alert preservation, bounded archive batches, frozen ID watermark, readback and publication failures, no overwrites, malformed archive entries, altered payload/count/hash/scope, offline verification, and MySQL statement compilation. The frontend renders copy-only state, age and count parity safely. No migration is needed (0012 remains head). Live MySQL, Windows wrapper, archive creation and browser checks are required on the operator's machine.

After a local copy and offline verification, verify that raw event and rollup counts remain equal and all alert statuses/versions are unchanged. If writers remained active, counts may legitimately grow. A separate tested full database backup and restore procedure is the next roadmap milestone; archive verification is not database restoration and does not demonstrate recoverability of the full application.
