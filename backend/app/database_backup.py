"""Local MySQL logical backup and recovery verification; never a web API."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import uuid
import shutil

import pymysql

SOURCE = "cybernex_db"
REVISION = "0012"
FORMAT = "cybernex-mysql-backup-v1"
TABLES = frozenset((
    "alembic_version", "roles", "users", "user_activity", "assets", "collectors",
    "security_events", "event_second_counts", "detection_alerts", "alert_activity",
    "incidents", "incident_alerts", "incident_activity", "threat_indicators",
    "threat_matches", "threat_indicator_audit", "threat_reputation_policies",
    "threat_reputation_checks", "alert_notification_reads",
))
DUMP_NAME = "database.sql"
MANIFEST_NAME = "manifest.json"
RESTORE_PATTERN = re.compile(r"cybernexrestore[a-f0-9]{12}\Z")
RESTORE_PRIVILEGES = frozenset(("SELECT", "INSERT", "CREATE", "ALTER", "INDEX", "REFERENCES"))
HEX = re.compile(r"[0-9a-f]{64}\Z")


class BackupError(RuntimeError):
    pass


def restore_name(name):
    if not isinstance(name, str) or not RESTORE_PATTERN.fullmatch(name):
        raise BackupError("Restore requires a new cybernexrestore<12 lowercase hex digits> schema.")
    return name


def identifier(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_]+", name):
        raise BackupError("Unexpected database identifier.")
    return "`" + name + "`"


def json_bytes(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def value_token(value):
    # Type tags distinguish NULL, the string "null", binary values and numbers.
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", str(value)]
    if isinstance(value, (float, Decimal)):
        return [type(value).__name__, str(value)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, (bytes, bytearray)):
        return ["bytes", bytes(value).hex()]
    if isinstance(value, (datetime, date, time)):
        return [type(value).__name__, value.isoformat()]
    if isinstance(value, timedelta):
        return ["timedelta", value.days, value.seconds, value.microseconds]
    raise BackupError("Unexpected database value type; cannot verify safely.")


def row_digest(cursor):
    digest = hashlib.sha256()
    columns = [c[0] for c in cursor.description]
    digest.update(json_bytes(columns) + b"\n")
    count = 0
    for row in cursor:
        digest.update(json_bytes([value_token(v) for v in row]) + b"\n")
        count += 1
    return count, digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def connect(database, user, password, port):
    # This operator tool is deliberately local-only.
    return pymysql.connect(host="127.0.0.1", port=port, user=user, password=password,
                           database=database, charset="utf8mb4", connect_timeout=10,
                           read_timeout=120, write_timeout=120, autocommit=True,
                           local_infile=False)


def inventory(cursor, database, *, empty=False):
    cursor.execute("SELECT DATABASE(), VERSION()")
    selected, version = cursor.fetchone()
    if selected != database or not str(version).startswith("8.0.") or "MariaDB" in version:
        raise BackupError("Expected the selected local MySQL 8.0 database.")
    cursor.execute("SELECT TABLE_NAME, TABLE_TYPE, ENGINE FROM information_schema.TABLES "
                   "WHERE TABLE_SCHEMA = %s", (database,))
    tables = cursor.fetchall()
    if empty:
        if tables:
            raise BackupError("Restore target is not empty. Existing data will not be overwritten.")
    elif {r[0] for r in tables} != TABLES or any(
            r[1] != "BASE TABLE" or r[2] != "InnoDB" for r in tables):
        raise BackupError("Expected exactly the revision 0012 CYBERNEX InnoDB tables.")
    # No triggers, views, routines or events are included in this application
    # backup format. The source operator should have metadata visibility.
    for catalog, column in (("TRIGGERS", "TRIGGER_SCHEMA"),
                            ("ROUTINES", "ROUTINE_SCHEMA"),
                            ("EVENTS", "EVENT_SCHEMA")):
        cursor.execute(f"SELECT COUNT(*) FROM information_schema.{catalog} WHERE {column}=%s",
                       (database,))
        if cursor.fetchone()[0]:
            raise BackupError("Unexpected database program objects; backup scope is unsupported.")
    cursor.execute("SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME "
                   "FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s", (database,))
    charset, collation = cursor.fetchone()
    if not re.fullmatch(r"[a-zA-Z0-9_]+", charset) or not re.fullmatch(r"[a-zA-Z0-9_]+", collation):
        raise BackupError("Unexpected database charset or collation.")
    return version, charset, collation


def snapshot(connection, database):
    """Fingerprint every column of every row, in deterministic primary-key order.

    Metadata and auto-increment counters are checked too. Writers and DDL must
    be stopped for the entire operator backup/restore exercise.
    """
    with connection.cursor() as cur:
        version, charset, collation = inventory(cur, database)
        cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        cur.execute("SET SESSION time_zone = '+00:00'")
        cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
    try:
        with connection.cursor() as cur:
            cur.execute("SELECT version_num FROM alembic_version")
            if cur.fetchall() != ((REVISION,),):
                raise BackupError("Unsupported migration revision; expected 0012.")
        result = {}
        for table in sorted(TABLES):
            quoted = identifier(table)
            with connection.cursor() as cur:
                cur.execute("SHOW CREATE TABLE " + quoted)
                ddl = cur.fetchone()[1]
                cur.execute("SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE "
                            "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND CONSTRAINT_NAME='PRIMARY' "
                            "ORDER BY ORDINAL_POSITION", (database, table))
                keys = [r[0] for r in cur.fetchall()]
            if not keys:
                raise BackupError("Missing primary key: " + table)
            with connection.cursor(pymysql.cursors.SSCursor) as cur:
                cur.execute("SELECT * FROM " + quoted + " ORDER BY "
                            + ", ".join(identifier(k) for k in keys))
                count, digest = row_digest(cur)
            result[table] = {"rows": count, "rows_sha256": digest,
                             "schema_sha256": hashlib.sha256(ddl.encode("utf-8")).hexdigest()}
        with connection.cursor() as cur:
            cur.execute("SELECT COALESCE(SUM(n),0) FROM event_second_counts")
            aggregated = int(cur.fetchone()[0])
            # Match the migration's database-collation grouping semantics;
            # a global sum alone cannot detect incorrectly allocated buckets.
            cur.execute("""
                SELECT COUNT(*) FROM (
                    SELECT bucket, collector_id, channel, provider, event_id
                    FROM (
                        SELECT CAST(DATE_FORMAT(event_time, '%Y-%m-%d %H:%i:%s') AS DATETIME) AS bucket,
                               collector_id, channel, provider, event_id, COUNT(*) AS delta
                        FROM security_events
                        GROUP BY bucket, collector_id, channel, provider, event_id
                        UNION ALL
                        SELECT bucket_start, collector_id, channel, provider, event_id, -n AS delta
                        FROM event_second_counts
                    ) AS counts
                    GROUP BY bucket, collector_id, channel, provider, event_id
                    HAVING SUM(delta) <> 0
                ) AS mismatches
            """)
            mismatches = int(cur.fetchone()[0])
        raw = result["security_events"]["rows"]
        if raw != aggregated or mismatches:
            raise BackupError("Raw/aggregate integrity differs; resolve it before backup validation.")
        return {"revision": REVISION, "mysql_version": version, "charset": charset,
                "collation": collation, "tables": result,
                "raw_events": raw, "aggregated_events": aggregated,
                "rollup_mismatches": mismatches}
    finally:
        connection.rollback()


def compare(expected, actual):
    """Return only non-sensitive differences, not row values or credentials."""
    errors = []
    for field in ("revision", "mysql_version", "charset", "collation", "raw_events", "aggregated_events", "rollup_mismatches"):
        if expected.get(field) != actual.get(field):
            errors.append(field)
    for table in sorted(TABLES):
        for field in ("rows", "rows_sha256", "schema_sha256"):
            if expected["tables"].get(table, {}).get(field) != actual["tables"].get(table, {}).get(field):
                errors.append(table + "." + field)
    if errors:
        raise BackupError("Database comparison failed: " + ", ".join(errors))


def file_digest(path):
    if not path.is_file() or path.is_symlink():
        raise BackupError("Expected a regular backup file.")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def exact_int(value):
    return type(value) is int and value >= 0


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or manifest.get("source") != SOURCE:
        raise BackupError("Unknown backup format or source.")
    restore_name(manifest.get("restore_schema"))
    if manifest.get("dump_file") != DUMP_NAME or not exact_int(manifest.get("dump_bytes")) or not manifest["dump_bytes"]:
        raise BackupError("Invalid dump metadata.")
    if not isinstance(manifest.get("dump_sha256"), str) or not HEX.fullmatch(manifest["dump_sha256"]):
        raise BackupError("Invalid dump digest.")
    snap = manifest.get("snapshot")
    if not isinstance(snap, dict) or snap.get("revision") != REVISION or not isinstance(snap.get("mysql_version"), str):
        raise BackupError("Unexpected snapshot revision.")
    for field in ("charset", "collation"):
        if not isinstance(snap.get(field), str) or not re.fullmatch(r"[a-zA-Z0-9_]+", snap[field]):
            raise BackupError("Invalid schema character metadata.")
    tables = snap.get("tables")
    if not isinstance(tables, dict) or set(tables) != TABLES:
        raise BackupError("Unexpected snapshot table inventory.")
    for table in tables.values():
        if not isinstance(table, dict) or not exact_int(table.get("rows")):
            raise BackupError("Invalid table counts.")
        for field in ("rows_sha256", "schema_sha256"):
            if not isinstance(table.get(field), str) or not HEX.fullmatch(table[field]):
                raise BackupError("Invalid table digest.")
    if (not exact_int(snap.get("raw_events")) or not exact_int(snap.get("aggregated_events"))
            or not exact_int(snap.get("rollup_mismatches"))
            or snap["raw_events"] != snap["aggregated_events"]
            or snap["raw_events"] != tables["security_events"]["rows"]
            or snap["rollup_mismatches"] != 0):
        raise BackupError("Invalid event integrity metadata.")
    return manifest


def verify(directory):
    directory = Path(directory).resolve(strict=True)
    file = directory / MANIFEST_NAME
    if file.is_symlink() or file.stat().st_size > 128 * 1024:
        raise BackupError("Invalid manifest file.")
    manifest = validate_manifest(json.loads(file.read_text(encoding="utf-8")))
    size, digest = file_digest(directory / DUMP_NAME)
    if size != manifest["dump_bytes"] or digest != manifest["dump_sha256"]:
        raise BackupError("Backup file size or SHA-256 differs.")
    return manifest


def check_output_directory(directory, repository):
    root = Path(directory).resolve()
    repo = Path(repository).resolve()
    if root == repo or root.is_relative_to(repo) or repo.is_relative_to(root):
        raise BackupError("Use a separate backup directory outside the repository.")
    root.mkdir(parents=True, exist_ok=True)
    return root


def executable(bin_dir, name):
    folder = Path(bin_dir).resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    path = folder / (name + suffix)
    if not path.is_file():
        raise BackupError("MySQL utility not found: " + name + suffix)
    return str(path)


def utility_args(bin_dir, program, user, port):
    if not isinstance(user, str) or not re.fullmatch(r"[a-zA-Z0-9_]{1,32}", user):
        raise BackupError("Unsupported MySQL user name.")
    return [executable(bin_dir, program), "--no-defaults", "--protocol=TCP",
            "--host=127.0.0.1", f"--port={port}", f"--user={user}",
            "--password", "--default-character-set=utf8mb4"]


def native_env():
    env = dict(os.environ)
    # Never forward a password environment variable to native tools.
    for key in tuple(env):
        if key.upper() in {"MYSQL_PWD", "CYBERNEX_DB_PASSWORD", "CYBERNEX_MIGRATION_PASSWORD"}:
            env.pop(key)
    return env


def backup(connection, user, port, bin_dir, output_dir, repository):
    root = check_output_directory(output_dir, repository)
    before = snapshot(connection, SOURCE)
    uid = uuid.uuid4().hex
    target = restore_name("cybernexrestore" + uid[:12])
    final = root / ("cnx-db-" + uid)
    incomplete = root / (".incomplete-" + uid)
    incomplete.mkdir(mode=0o700)
    try:
        dump = incomplete / DUMP_NAME
        args = utility_args(bin_dir, "mysqldump", user, port) + [
            "--single-transaction", "--quick", "--no-tablespaces", "--set-gtid-purged=OFF",
            "--skip-add-drop-table", "--skip-add-locks", "--skip-disable-keys",
            "--skip-lock-tables", "--skip-triggers", "--skip-routines", "--skip-events",
            "--no-create-db", "--column-statistics=0",
            "--hex-blob", SOURCE,
        ]
        print("Enter the source MySQL password again at the native MySQL prompt.", flush=True)
        # No shell, no password in arguments, no defaults option-file password.
        with dump.open("xb") as stream:
            subprocess.run(args, stdout=stream, env=native_env(), check=True)
        size, digest = file_digest(dump)
        if not size:
            raise BackupError("Native utility produced an empty dump.")
        compare(before, snapshot(connection, SOURCE))
        manifest = {"format": FORMAT, "source": SOURCE, "created_at_utc": utc_now(),
                    "restore_schema": target, "dump_file": DUMP_NAME, "dump_bytes": size,
                    "dump_sha256": digest, "snapshot": before}
        (incomplete / MANIFEST_NAME).write_bytes(json_bytes(manifest) + b"\n")
        verify(incomplete)
        incomplete.rename(final)
        return final, manifest
    except BaseException:
        # Never delete the source, another backup or an existing database.
        shutil.rmtree(incomplete)
        raise


def assert_restore_grants(connection, database):
    """Fail closed on any global/schema/role privilege beyond the exact drill grant."""
    restore_name(database)
    with connection.cursor() as cur:
        cur.execute("SHOW GRANTS")
        grants = [r[0] for r in cur.fetchall()]
        cur.execute("SELECT CURRENT_USER(), CURRENT_ROLE()")
        account, role = cur.fetchone()
    if role != "NONE" or not account.startswith("cnxrestore") or account.split("@", 1)[0] != "cnxrestore" + database[-12:]:
        raise BackupError("Use only the dedicated restore user for this archive; no active roles.")
    # MySQL SHOW GRANTS emits a deterministic GRANT ... ON ... TO ... for
    # object privileges. No wildcards exist in the generated schema name.
    seen = set()
    for grant in grants:
        match = re.fullmatch(r"GRANT (.+?) ON (.+?) TO (`[^`]+`@`[^`]+`)", grant)
        if not match:
            raise BackupError("Unexpected restore account grant; stop.")
        privileges, scope, _ = match.groups()
        if scope == "*.*" and privileges == "USAGE":
            continue
        if scope != identifier(database) + ".*":
            raise BackupError("Restore account has privileges outside the isolated schema.")
        seen.update(privileges.split(", "))
    if seen != RESTORE_PRIVILEGES:
        raise BackupError("Restore account does not have the exact restricted drill privileges.")


def prepare_restore(connection, manifest):
    database = restore_name(manifest["restore_schema"])
    assert_restore_grants(connection, database)
    with connection.cursor() as cur:
        actual = inventory(cur, database, empty=True)
    expected = manifest["snapshot"]
    if actual != (expected["mysql_version"], expected["charset"], expected["collation"]):
        raise BackupError("Restore schema/server settings differ from the backup.")


def restore(connection, directory, user, port, bin_dir, *, confirmation):
    directory = Path(directory).resolve(strict=True)
    manifest = verify(directory)
    target = restore_name(manifest["restore_schema"])
    if confirmation != target:
        raise BackupError("Type the exact generated restore schema to confirm.")
    prepare_restore(connection, manifest)
    if user != "cnxrestore" + target[-12:]:
        raise BackupError("Use the archive-specific restricted restore account.")
    args = utility_args(bin_dir, "mysql", user, port) + [
        "--binary-mode", "--local-infile=0", "--batch", "--database=" + target,
    ]
    print("Enter the restricted restore account password again at the native MySQL prompt.", flush=True)
    # Verify the very same open input handle before it is sent to the utility.
    with (directory / DUMP_NAME).open("rb") as stream:
        digest = hashlib.sha256()
        size = 0
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(block)
            digest.update(block)
        if size != manifest["dump_bytes"] or digest.hexdigest() != manifest["dump_sha256"]:
            raise BackupError("Backup changed since verification.")
        stream.seek(0)
        subprocess.run(args, stdin=stream, stdout=subprocess.DEVNULL, env=native_env(), check=True)
    compare(manifest["snapshot"], snapshot(connection, target))
    return manifest


def validate_restored(connection, directory):
    manifest = verify(directory)
    target = restore_name(manifest["restore_schema"])
    assert_restore_grants(connection, target)
    compare(manifest["snapshot"], snapshot(connection, target))
    return manifest
