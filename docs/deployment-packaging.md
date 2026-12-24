# Local deployment source packaging

This milestone packages a **committed** CYBERNEX source snapshot for a configured
Windows 11, Python 3.11, Node.js and MySQL 8 local environment. It is not a
self-contained installer, Windows Service, container image, database backup,
cloud deployment or production network configuration. Existing runtime
supervision and local privileges are unchanged.

## Security baseline

PR 23 (0e3809d) added direct API request bounds and response protections.
The operator's Windows regression passed 655 backend tests (one skipped)
and 41 frontend tests. On 24 December 2026, the operator's pip-audit
reported nine rows (five distinct advisory IDs) for setuptools 65.5.0.
After updating setuptools to 84.1.0, pip-audit reported no known
vulnerabilities for the supplied installed Python package inventory.
That report is point-in-time, does not cover Node/OS/MySQL vulnerabilities,
and is not a claim that CYBERNEX is vulnerability-free.

## Preflight

From a normal, non-elevated PowerShell terminal in the configured checkout:

~~~powershell
Set-Location E:\CYBERNEX
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py preflight --root .
~~~

The check requires the expected local database selectors (localhost or
127.0.0.1, port 3306, cybernex_app, cybernex_db), runtime source files,
the assessed setuptools pin in both dependency manifests, and presence
of the existing venv, Node and PowerShell. It does not inspect or output
passwords, JWT secrets, collector API keys or DPAPI material. It does not
validate installed executable versions, database connectivity or privileges,
or apply any configuration; use the existing readiness check and supervisor.
Migration credentials are separate; no automatic migrations are performed.
See service-collector-automation.md and database-backup-restore.md.

## Build and verify

Run the focused deployment test and existing regressions before committing.

~~~powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_release_bundle.py -q
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location ..
~~~

After committing the tested feature, create a new output directory outside
the checkout. For the final release use the final reviewed main commit.

~~~powershell
Set-Location E:\CYBERNEX
$release = "E:\CYBERNEX_BACKUPS\releases"
New-Item -ItemType Directory -Path $release -Force | Out-Null
$archive = Join-Path $release ("CYBERNEX-source-" + (git rev-parse --short HEAD) + ".zip")
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py build --root . --output $archive
if ($LASTEXITCODE -ne 0) { throw "Build failed." }
.\backend\.venv\Scripts\python.exe .\ops\release_bundle.py verify --archive $archive
if ($LASTEXITCODE -ne 0) { throw "Verification failed." }
Get-FileHash -LiteralPath $archive -Algorithm SHA256
~~~

The builder requires a clean Git checkout. It selects regular committed files
from named source, docs, dependency manifest and asset paths; it reads Git
objects rather than potentially changed working copies. Local untracked
files, Git metadata, virtual environments, certificate/private key types,
database exports, checkpoints, logs, backups and credential/runtime
directories are not selected. Selection is a path/type filter, **not a
content secret scan**: review committed source and the archive inventory
before publishing. The output never overwrites an existing ZIP.
No generated date or randomized value is added to the manifest. The exact
archive hash may depend on Python/zlib versions.

The verifier reads without extracting, rejects ambiguous paths and
unexpected, duplicate, encrypted or non-regular entries, checks size bounds
and exact inventory, and compares each file SHA-256 with the manifest. It
also reports the entire ZIP hash and claimed source commit. Keep the expected
hash separately through a trusted channel; integrity is not a digital
signature or independent proof of the commit's origin. Verify using a
trusted copy of release_bundle.py, not the unverified archive itself.

## Deploy safely

1. Keep the source ZIP and independently recorded SHA-256 outside the live
   application. Verify both before use. Review the contents and only extract
   a trusted bundle to a **new empty directory**. Do not overwrite a live
   checkout or restore into the source database.
2. On a fresh machine, install the compatible Python, Node, MySQL and Git
   prerequisites separately. Provision the local database, restricted app
   and migrator accounts, secrets and schema using the existing project
   setup procedures; a ZIP does not create these. A restored database must
   be validated separately. Some machine-specific bootstrap and SQL files
   are deliberately not included.
3. Create backend/.venv and install the reviewed requirements.lock.txt
   using the configured Python interpreter. Audit the installed versions
   and run regression tests before starting the application. The lock file
   is version-pinned, not a wheelhouse or hash-locked offline installer.
4. Re-provision application, migration and collector credentials through the
   existing local procedures. Do not copy credentials or runtime directories
   into an archive. The collector is opt-in, in a separate elevated terminal
   of the appropriate Windows account; optional Linux lab relay and external
   reputation integrations are not started automatically.
5. With one configured stack only and MySQL running, use
   ops/run-local-stack.ps1 -Mode run -Profile stack. Confirm API readiness
   and dashboard login on loopback, then run the authorized collector profile
   separately if desired. Stop using the supervisor before switching roots.

Only a source bundle build/verify and existing configured local operation
are in scope for this milestone. A clean-machine deployment, signed release,
production capacity/availability, OS/network hardening and offsite recovery
are not established by these checks.
