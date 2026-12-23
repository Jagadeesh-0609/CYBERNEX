# SHA-256 file telemetry and reputation

This extends the CYBERNEX 0009 schema and advanced threat intelligence from PR
11. No new migration, table, database grants, dependency or Windows settings
are required. Existing IOC and reputation tables accept the new kind
`sha256`; file observations reuse the existing security event pipeline.
The earlier threat intelligence documents describe the preceding milestones.

## Explicit local collection

The one-shot Windows collector hashes one explicitly selected regular file,
up to 100 MiB, on a fixed local drive using a read-only handle that excludes
concurrent writes/deletion while open. It rejects network shares, device paths,
alternate data streams, directories and reparse points. Use a stable trusted
directory; path checks are not an attack-proof sandbox against concurrent
privileged path replacement. It neither launches nor modifies the file.
There is no automatic disk crawl, arbitrary remote file collection, process
monitoring, continuous file integrity monitoring, or automatic remediation.

```powershell
Set-Location E:\CYBERNEX
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\collectors\windows\file-hash.ps1 -CollectorId 7 -Path "E:\Path\To\AuthorizedFile.txt"
```

It reuses collector 7's existing local encrypted credential (adjust ID for
another registered collector). No administrator access is required beyond the
file and credential's existing read permissions. The script submits metadata
to the existing loopback API only, using the same authenticated event ingestion
and deduplication. Each manual invocation creates a new observation; identical
replays of the same event identity are deduplicated, not all independent
observations of identical bytes.

| Event identity | Meaning |
|---|---|
| Channel | CYBERNEX/File |
| Provider | CYBERNEX-FileHash |
| Event ID | 65002 |
| Sha256 | 64 hexadecimal digits, normalized lowercase |
| FileName | Basename only |
| SizeBytes | Decimal size (0–104857600) |
| CollectionMethod | explicit-local-file |

Neither path nor file contents are transmitted. Do not select personal,
credential, sensitive or unauthorized files. Even a basename or hash may
identify sensitive material. The server validates the reserved event identity
and exact fields, but an authenticated collector's report is not independently
attested. File observations are available to all three SOC roles, filterable
by asset, with links to direct trigger alerts. No direct trigger does not mean
no historical match, since CNX-008 groups repeated observations by asset and
15-minute bucket.

## Matching and reputation

Add a reviewed `sha256` indicator in Threat intelligence (uppercase allowed
at entry), then collect an authorized file. The existing CNX-008 rule uses
the exact recorded digest, requires current activation and event time within
its one-hour window, and preserves match provenance and observed basename,
size and collection method in the immutable alert snapshot. The source IP is
not inferred. No file execution, infection or attack is asserted.

VirusTotal supports existing file report retrieval by SHA-256 using
GET https://www.virustotal.com/api/v3/files/{id}. This API retrieves an
existing report only. There is no upload, rescan request, download or file
content submission. Only explicitly approved public non-confidential hashes
may be queried. Review provider terms and disclosure before approval; a hash
is still sensitive when it identifies confidential content. AbuseIPDB is for
IP reputation and remains ineligible for hashes.

The same 24-hour successful cache, rate limits and provider audit records
apply across IP, domain and hash lookups. Keys are unchanged and remain
process-scoped. Provider report identity is validated; core analysis counts
are saved, not vendor names, filenames, raw payloads or sandbox data. Large
or malformed responses can be rejected by the existing response safety limit.
A 404 means the existing report was not found, not that the file is safe.
Only a fresh successful cached result under current consent is included in a
new CNX-008 alert. No retroactive alteration of already-generated evidence.

Official provider reference:
https://docs.virustotal.com/reference/file-info
https://docs.virustotal.com/reference/files
https://docs.virustotal.com/reference/public-vs-premium-api

## Local validation

Run the targeted and full automated suites after the reviewed installer:
```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_file_telemetry.py -v
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location E:\CYBERNEX
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs
```

Build validation: 32 focused tests, 339 backend total, 18 frontend tests;
isolated browser smoke covered the observations page, direct trigger alert,
file metadata PDF, hash lookup, admin consent and viewer read-only access.
The provider test uses mocked transport, and the Windows PowerShell collector
requires validation on Windows. There was no real file hashing on the user's
computer or live hash API lookup during this build.

For a safe live test create a unique empty local text file with New-Item,
verify its SHA-256 with Get-FileHash, and add the well-known empty-file digest
as a low-confidence authorized validation indicator (not malicious):
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.
Only if approved for public disclosure under the provider terms, approve
VirusTotal for the indicator and let the worker retrieve an existing report.
Wait for completion before collection if checking the cached snapshot. Run
the collector above against exactly the empty file. Verify 65002 in Events,
File observations, a CNX-008 alert, its source IP not recorded, SHA-256
evidence and PDF. Record it as authorized validation, close the test alert,
deactivate the test indicator and remove only the empty test file you created.
If the provider has no report, document that as not found; the local match
still works. Do not download malware or create fake live event entries.

The schema should remain Alembic 0009 (head).
