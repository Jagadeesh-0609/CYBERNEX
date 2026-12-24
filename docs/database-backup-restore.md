# Database backup and isolated restore validation

This is the next operational recovery milestone after verified event archival.
It is an administrator-run local tool, not a web endpoint. The current scope
is the full CYBERNEX application schema at migration **0012** on local MySQL
8.0, with its 19 InnoDB tables (including Alembic). It uses the installed
native MySQL utilities, not a custom SQL dump parser. No migration is added.

## Prerequisites and boundaries

- Use a private, access-controlled backup location outside the repository,
  for example `E:\CYBERNEX_BACKUPS\database`. Restrict access before creating
  backups; dumps contain event evidence, user password hashes, collector
  credential hashes, and other sensitive records. This utility does not encrypt.
- Stop all CYBERNEX writers (backend, collectors, detector, reputation jobs,
  scheduled jobs) and close the frontend before taking the backup. Keep MySQL
  running. Prevent other operators from writing or changing the schema for the
  entire drill. No automated service stopping is included.
- Use local MySQL 8.0 server utilities `mysqldump.exe` and `mysql.exe`.
  The PowerShell wrapper discovers the standard MySQL Server 8.0 installation
  or accepts `-MySqlBin`. Use the matching trusted installation, not a download
  from an unknown source.
- The source is fixed to `cybernex_db` on 127.0.0.1. Use the existing
  administrator account (default `root`) for source metadata visibility and
  dumping only. Passwords are entered interactively. Never put them in
  commands, archives, screenshots, or Git.
- The backup includes schema DDL and rows, not MySQL server users/grants,
  system schemas, server configuration, app DPAPI credentials, environment
  files, external archives, or the operating system. Unsupported application
  views, stored programs, triggers, non-InnoDB tables or schema revisions stop
  the operation. This is not a physical server backup or point-in-time recovery.
- Only restore the locally generated trusted backup. SHA-256 checks accidental
  modification; they are not a signature, encryption or a defense against
  someone replacing both the dump and manifest.

## 1. Run the backup

From `E:\CYBERNEX\backend`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-database-backup.ps1 -Mode backup -Directory "E:\CYBERNEX_BACKUPS\database" -ConfirmBackup
```

Enter the source MySQL password at the Python password prompt and at the
native mysqldump prompt. The utility snapshots the table inventory and
fingerprints, invokes the logical dump, then checks the source again before
publishing the backup. If a change is detected, the incomplete output is
not published. The two snapshots are comparison points, not a guarantee
against intervening writes; stopping writers is mandatory.

The native dump uses a consistent InnoDB transaction and excludes database
creation/drop, per-table drop commands, global GTID changes and restore table
locks. The generated directory contains `database.sql` and `manifest.json`.
The manifest includes byte size, dump SHA-256, migration revision, database
charset/collation, MySQL version, and every table's row count, ordered
full-row digest and SHOW CREATE TABLE digest (including next auto-increment
metadata). It also checks the raw/aggregate total and all per-second groups.

## 2. Independently verify the archive

```powershell
$backup = Read-Host "Complete generated backup directory"
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-database-backup.ps1 -Mode verify -Directory $backup
```

Expected: `BACKUP INTEGRITY: PASS`. This is an offline file check, not a
restore result. Keep the printed generated schema and account names.

## 3. Create a fresh, restricted recovery schema

In MySQL Workbench using the existing administrator connection, replace
`RESTORE_DB`, `RESTORE_USER`, `SOURCE_CHARSET`, and `SOURCE_COLLATION` with
the exact names and settings printed in the verified manifest.
The generated schema is `cybernexrestore` plus 12 lowercase hexadecimal
digits; the account is `cnxrestore` plus the same digits.

```sql
CREATE DATABASE `RESTORE_DB`
  CHARACTER SET SOURCE_CHARSET COLLATE SOURCE_COLLATION;
CREATE USER 'RESTORE_USER'@'localhost' IDENTIFIED BY RANDOM PASSWORD;
GRANT SELECT, INSERT, CREATE, ALTER, INDEX, REFERENCES
  ON `RESTORE_DB`.* TO 'RESTORE_USER'@'localhost';
```

Do not use IF NOT EXISTS, wildcard database names, existing accounts,
GRANT ALL, roles or global privileges. If any command fails, stop.
Save the generated password privately in a password manager or secure
local record for this drill; do not send it or screenshot the result.
Do not connect the CYBERNEX backend to the restored database. The account
has no write privilege on the original schema. If the native local TCP
connection cannot authenticate, review the exact host account with the
administrator; do not grant broad remote access.

## 4. Restore and compare

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-database-backup.ps1 -Mode restore -Directory $backup
```

Type only the exact generated restore schema when asked, then type the
restricted restore password twice (Python and native client). The script
checks the exact account and grants, target name, empty schema and source
server/charset/collation match before importing. The native client uses
batch binary mode with local infile disabled. Restore DDL is not transactional;
a failed import may leave a partially populated isolated schema. Never
retry into a nonempty target or automatically drop it. Keep it isolated for
investigation; generate a new backup and target when ready.

Expected: `ISOLATED RESTORE VALIDATION: PASS`. This compares the frozen
snapshot (not potentially changed live rows) with every restored table's
schema and content, checks the revision and full rollup consistency. It
does not start the application or prove arbitrary business workflows work.

## 5. Independent comparison and source preservation

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-database-backup.ps1 -Mode compare -Directory $backup
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\run-database-backup.ps1 -Mode check-source -Directory $backup
```

The first command must pass with the restricted account. The second must
pass with the original source administrator while the writers remain stopped.
Only then resume the normal application services using the original
configuration. No schema cleanup, purge, failover, scheduled backups,
encryption, disaster-recovery timing claim, or service automation is enabled.

## Tests

`python -m pytest tests/test_database_backup.py -q` tests guards, manifest
validation, row/schema fingerprint comparison and simulated native utility
paths. `python -m pytest tests -q` runs existing backend regression tests.
Actual MySQL 8.0 and Windows prompt behavior must be verified on the
operator's machine. Keep SQL dumps, manifests and credentials out of Git.

MySQL 8.0 reference:
- https://dev.mysql.com/doc/refman/8.0/en/mysqldump.html
- https://dev.mysql.com/doc/refman/8.0/en/mysql-command-options.html
- https://dev.mysql.com/doc/refman/8.0/en/mysql-commands.html
