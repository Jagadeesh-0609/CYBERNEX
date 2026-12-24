"""Backup guards and comparison tests with simulated MySQL/native utilities.

The actual Windows/MySQL recovery drill is separate from these tests.
"""
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import hashlib
import json
import subprocess
from unittest.mock import MagicMock

import pytest

from app import database_backup as db
from app.scripts import database_backup as cli

TARGET = "cybernexrestoreabcdef123456"
USER = "cnxrestoreabcdef123456"
VERSION = "8.0.45"
SCHEMA = {"mysql_version": VERSION, "charset": "utf8mb4", "collation": "utf8mb4_0900_ai_ci"}
DIGEST = "a" * 64


def reference():
    counts = {t: {"rows": 0, "schema_sha256": DIGEST, "rows_sha256": DIGEST}
              for t in db.TABLES}
    counts["security_events"]["rows"] = 14
    return {"revision": "0012", **SCHEMA, "tables": counts, "raw_events": 14,
            "aggregated_events": 14, "rollup_mismatches": 0}


def bundle(tmp_path):
    directory = tmp_path / "backup"
    directory.mkdir()
    data = b"-- test dump only\n"
    (directory / db.DUMP_NAME).write_bytes(data)
    manifest = {"format": db.FORMAT, "source": db.SOURCE, "restore_schema": TARGET,
                "dump_file": db.DUMP_NAME, "dump_bytes": len(data),
                "dump_sha256": hashlib.sha256(data).hexdigest(), "snapshot": reference()}
    (directory / db.MANIFEST_NAME).write_text(json.dumps(manifest))
    return directory, manifest


def write_manifest(directory, manifest):
    (directory / db.MANIFEST_NAME).write_text(json.dumps(manifest))


@pytest.mark.parametrize("name", ["cybernex_db", "mysql", "cybernex_benchmark", "", None,
                                  "cybernexrestoreABCDEF123456", "../cybernexrestoreabcdef123456",
                                  "cybernexrestoreabcdef123456;DROP"])
def test_restore_name_rejects_existing_or_unsafe_schemas(name):
    with pytest.raises(db.BackupError):
        db.restore_name(name)


def test_exact_generated_name():
    assert db.restore_name(TARGET) == TARGET


def test_digest_keeps_type_null_and_microseconds():
    assert db.value_token(None) != db.value_token("null")
    assert db.value_token(1) != db.value_token("1")
    assert db.value_token(b"hello") != db.value_token("hello")
    assert db.value_token(datetime(2026, 1, 1, 0, 0, 0, 1)) != db.value_token(datetime(2026, 1, 1))


def test_full_row_hash_binds_column_names_and_values():
    class Cursor:
        def __init__(self, columns, rows):
            self.description = [(c,) for c in columns]
            self.rows = rows
        def __iter__(self):
            return iter(self.rows)
    a = db.row_digest(Cursor(["id","data"], [(1,"one"), (2,"two")]))
    b = db.row_digest(Cursor(["id","data"], [(1,"one"), (2,"TWO")]))
    c = db.row_digest(Cursor(["id","other"], [(1,"one"), (2,"two")]))
    assert a[0] == b[0] == c[0] == 2 and len({a[1], b[1], c[1]}) == 3


def test_verify_bundle_and_reject_changed_bytes(tmp_path):
    path, manifest = bundle(tmp_path)
    assert db.verify(path) == manifest
    (path / db.DUMP_NAME).write_bytes(b"x" * manifest["dump_bytes"])
    with pytest.raises(db.BackupError, match="SHA-256"):
        db.verify(path)


@pytest.mark.parametrize("mutation", [
    lambda m: m.update(source="mysql"),
    lambda m: m.update(restore_schema="cybernex_db"),
    lambda m: m.update(dump_file="../database.sql"),
    lambda m: m.update(dump_bytes=True),
    lambda m: m["snapshot"].update(revision="0001"),
    lambda m: m["snapshot"]["tables"].pop("users"),
    lambda m: m["snapshot"]["tables"]["users"].update(rows=-1),
    lambda m: m["snapshot"]["tables"]["users"].update(rows_sha256="fake"),
    lambda m: m["snapshot"].update(collation="x; DROP"),
    lambda m: m["snapshot"].update(aggregated_events=15),
    lambda m: m["snapshot"].update(rollup_mismatches=1),
])
def test_manifest_rejects_invalid_scope(tmp_path, mutation):
    path, manifest = bundle(tmp_path)
    mutation(manifest)
    write_manifest(path, manifest)
    with pytest.raises(db.BackupError):
        db.verify(path)


@pytest.mark.parametrize("table", sorted(db.TABLES))
def test_equal_counts_cannot_hide_changed_table_content(table):
    expected = reference()
    actual = deepcopy(expected)
    actual["tables"][table]["rows_sha256"] = "b" * 64
    with pytest.raises(db.BackupError, match=table + ".rows_sha256"):
        db.compare(expected, actual)


def test_schema_change_detected():
    actual = reference()
    actual["tables"]["security_events"]["schema_sha256"] = "b" * 64
    with pytest.raises(db.BackupError, match="schema_sha256"):
        db.compare(reference(), actual)


def restricted_connection(*extra, role="NONE", account=USER):
    connection = MagicMock()
    cur = connection.cursor.return_value.__enter__.return_value
    cur.fetchall.return_value = (
        ("GRANT USAGE ON *.* TO `" + account + "`@`localhost`",),
        ("GRANT SELECT, INSERT, CREATE, REFERENCES, INDEX, ALTER ON `" + TARGET
         + "`.* TO `" + account + "`@`localhost`",),
        *((grant,) for grant in extra),
    )
    cur.fetchone.return_value = (account + "@localhost", role)
    return connection


def test_restricted_restore_account():
    db.assert_restore_grants(restricted_connection(), TARGET)


@pytest.mark.parametrize("grant", [
    "GRANT ALL PRIVILEGES ON *.* TO `" + USER + "`@`localhost`",
    "GRANT SELECT ON `cybernex_db`.* TO `" + USER + "`@`localhost`",
    "GRANT DROP ON `" + TARGET + "`.* TO `" + USER + "`@`localhost`",
    "GRANT `some_role`@`%` TO `" + USER + "`@`localhost`",
    "GRANT SELECT ON `" + TARGET + "`.* TO `" + USER + "`@`localhost` WITH GRANT OPTION",
])
def test_excess_privileges_rejected(grant):
    with pytest.raises(db.BackupError):
        db.assert_restore_grants(restricted_connection(grant), TARGET)


def test_root_or_roles_rejected():
    for conn in (restricted_connection(account="root"), restricted_connection(role="admin@%")):
        with pytest.raises(db.BackupError):
            db.assert_restore_grants(conn, TARGET)


def test_output_directory_outside_repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for path in (repo, repo / "backup", tmp_path):
        with pytest.raises(db.BackupError):
            db.check_output_directory(path, repo)
    assert db.check_output_directory(tmp_path / "safe", repo).is_dir()


def mock_native(monkeypatch, payload=b"-- native dump sample"):
    calls = []
    monkeypatch.setattr(db, "executable", lambda folder, name: name)
    def call(args, **kwargs):
        calls.append((args, kwargs))
        if "stdout" in kwargs and hasattr(kwargs["stdout"], "write"):
            kwargs["stdout"].write(payload)
        return subprocess.CompletedProcess(args, 0)
    monkeypatch.setattr(db.subprocess, "run", call)
    return calls


def test_backup_native_safe_flags_and_manifest(tmp_path, monkeypatch):
    calls = mock_native(monkeypatch)
    monkeypatch.setattr(db, "snapshot", lambda conn, schema: reference())
    monkeypatch.setenv("MYSQL_PWD", "never-forward")
    monkeypatch.setenv("CYBERNEX_DB_PASSWORD", "never-forward")
    directory, manifest = db.backup(None, "root", 3306, "bin", tmp_path / "safe", tmp_path / "repo")
    args, kwargs = calls[0]
    assert {"--single-transaction", "--no-tablespaces", "--set-gtid-purged=OFF",
            "--skip-add-drop-table", "--no-create-db", "--password"} <= set(args)
    assert args[-1] == db.SOURCE
    assert "--databases" not in args and "--all-databases" not in args
    assert "MYSQL_PWD" not in kwargs["env"] and "CYBERNEX_DB_PASSWORD" not in kwargs["env"]
    assert db.verify(directory) == manifest
    assert len(calls) == 1


def test_backup_drift_aborts_unpublished_copy(tmp_path, monkeypatch):
    mock_native(monkeypatch)
    different = reference()
    different["tables"]["users"]["rows_sha256"] = "b" * 64
    snapshots = iter([reference(), different])
    monkeypatch.setattr(db, "snapshot", lambda conn, schema: next(snapshots))
    with pytest.raises(db.BackupError):
        db.backup(None, "root", 3306, "bin", tmp_path / "safe", tmp_path / "repo")
    assert list((tmp_path / "safe").iterdir()) == []


def test_native_error_aborts_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "snapshot", lambda conn, schema: reference())
    monkeypatch.setattr(db, "executable", lambda folder, name: name)
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(2, "mysqldump")
    monkeypatch.setattr(db.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        db.backup(None, "root", 3306, "bin", tmp_path / "safe", tmp_path / "repo")
    assert not list((tmp_path / "safe").iterdir())


def test_target_requires_explicit_confirmation_and_restricted_account(tmp_path, monkeypatch):
    path, _ = bundle(tmp_path)
    calls = mock_native(monkeypatch)
    with pytest.raises(db.BackupError, match="confirm"):
        db.restore(None, path, USER, 3306, "bin", confirmation="cybernex_db")
    with pytest.raises(db.BackupError):
        db.restore(restricted_connection(account="root"), path, "root", 3306, "bin", confirmation=TARGET)
    assert not calls


def test_restore_nonempty_preflight_stops_native_import(tmp_path, monkeypatch):
    path, _ = bundle(tmp_path)
    calls = mock_native(monkeypatch)
    def nonempty(*args, **kwargs):
        raise db.BackupError("Restore target is not empty.")
    monkeypatch.setattr(db, "inventory", nonempty)
    with pytest.raises(db.BackupError, match="not empty"):
        db.restore(restricted_connection(), path, USER, 3306, "bin", confirmation=TARGET)
    assert not calls


def test_restore_executes_only_exact_target_and_checks_snapshot(tmp_path, monkeypatch):
    path, manifest = bundle(tmp_path)
    calls = mock_native(monkeypatch)
    monkeypatch.setattr(db, "inventory", lambda *args, **kw: (VERSION, SCHEMA["charset"], SCHEMA["collation"]))
    schemas = []
    def snapshot(conn, schema):
        schemas.append(schema)
        return reference()
    monkeypatch.setattr(db, "snapshot", snapshot)
    assert db.restore(restricted_connection(), path, USER, 3306, "bin", confirmation=TARGET) == manifest
    args, _ = calls[0]
    assert "--database=" + TARGET in args
    assert "--binary-mode" in args and "--local-infile=0" in args
    assert db.SOURCE not in args and schemas == [TARGET]


def test_restore_changed_values_do_not_pass(tmp_path, monkeypatch):
    path, _ = bundle(tmp_path)
    mock_native(monkeypatch)
    monkeypatch.setattr(db, "inventory", lambda *args, **kw: (VERSION, SCHEMA["charset"], SCHEMA["collation"]))
    changed = reference()
    changed["tables"]["detection_alerts"]["rows_sha256"] = "b" * 64
    monkeypatch.setattr(db, "snapshot", lambda *a: changed)
    with pytest.raises(db.BackupError, match="detection_alerts"):
        db.restore(restricted_connection(), path, USER, 3306, "bin", confirmation=TARGET)


def test_restore_verify_rejects_tampering_before_connection(tmp_path, monkeypatch):
    path, _ = bundle(tmp_path)
    (path / db.DUMP_NAME).write_text("changed")
    connection = MagicMock()
    with pytest.raises(db.BackupError):
        db.restore(connection, path, USER, 3306, "bin", confirmation=TARGET)
    connection.cursor.assert_not_called()


def test_offline_verify_does_not_connect(tmp_path, monkeypatch, capsys):
    path, _ = bundle(tmp_path)
    connect = MagicMock(side_effect=AssertionError("offline"))
    monkeypatch.setattr(db, "connect", connect)
    cli.run(cli.parser().parse_args(["verify", "--directory", str(path)]))
    assert "BACKUP INTEGRITY: PASS" in capsys.readouterr().out
    connect.assert_not_called()


def test_unconfirmed_backup_does_not_connect(tmp_path, monkeypatch):
    connect = MagicMock()
    monkeypatch.setattr(db, "connect", connect)
    with pytest.raises(db.BackupError):
        cli.run(cli.parser().parse_args(["backup", "--directory", str(tmp_path)]))
    connect.assert_not_called()


class SnapshotCursor:
    """Simulate selected MySQL query contracts while tracking write attempts."""
    def __init__(self, conn):
        self.conn = conn
        self.rows = ()
        self.description = ()
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def execute(self, statement, args=None):
        self.conn.commands.append(statement)
        if statement.startswith("SELECT DATABASE()"):
            self.rows = ((self.conn.database, VERSION),)
        elif statement.startswith("SELECT TABLE_NAME,"):
            self.rows = tuple((t, "BASE TABLE", "InnoDB") for t in sorted(self.conn.tables))
        elif statement.startswith("SELECT COUNT(*) FROM information_schema"):
            self.rows = ((0,),)
        elif statement.startswith("SELECT DEFAULT_CHARACTER"):
            self.rows = ((SCHEMA["charset"], SCHEMA["collation"]),)
        elif statement.startswith("SELECT version_num"):
            self.rows = ((self.conn.revision,),)
        elif statement.startswith("SHOW CREATE TABLE"):
            self.rows = (("table", statement + " (id INTEGER PRIMARY KEY)"),)
        elif statement.startswith("SELECT COLUMN_NAME"):
            self.rows = () if self.conn.missing_pk else (("id",),)
        elif statement.startswith("SELECT *"):
            self.description = (("id",), ("payload",))
            self.rows = ((1, "a"), (2, "b"))
        elif statement.startswith("SELECT COALESCE"):
            self.rows = ((self.conn.aggregate,),)
        elif "AS mismatches" in statement:
            self.rows = ((self.conn.mismatches,),)
        elif statement.startswith(("SET SESSION", "START TRANSACTION")):
            self.rows = ()
        else:
            raise AssertionError("Unexpected database command")
    def fetchone(self):
        return self.rows[0]
    def fetchall(self):
        return self.rows
    def __iter__(self):
        return iter(self.rows)


class SnapshotConnection:
    def __init__(self, database=db.SOURCE, tables=db.TABLES, revision="0012", aggregate=2, mismatches=0, missing_pk=False):
        self.database = database
        self.tables = tables
        self.revision = revision
        self.aggregate = aggregate
        self.mismatches = mismatches
        self.missing_pk = missing_pk
        self.commands = []
        self.rolled_back = False
    def cursor(self, *args):
        return SnapshotCursor(self)
    def rollback(self):
        self.rolled_back = True


def test_snapshot_streams_every_table_with_read_only_transaction():
    conn = SnapshotConnection()
    result = db.snapshot(conn, db.SOURCE)
    assert result["raw_events"] == result["aggregated_events"] == 2
    assert set(result["tables"]) == db.TABLES
    assert all(t["rows"] == 2 for t in result["tables"].values())
    assert sum(c.startswith("SELECT *") for c in conn.commands) == len(db.TABLES)
    assert "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY" in conn.commands
    assert conn.rolled_back


@pytest.mark.parametrize("kw", [{"revision": "0011"}, {"aggregate": 3},
                                 {"mismatches": 1}, {"missing_pk": True}])
def test_snapshot_rejects_inconsistent_data_and_rolls_back(kw):
    conn = SnapshotConnection(**kw)
    with pytest.raises(db.BackupError):
        db.snapshot(conn, db.SOURCE)
    assert conn.rolled_back


def test_inventory_rejects_incomplete_source_or_nonempty_target():
    with pytest.raises(db.BackupError, match="exactly"):
        db.inventory(SnapshotConnection(tables={"users"}).cursor(), db.SOURCE)
    with pytest.raises(db.BackupError, match="not empty"):
        db.inventory(SnapshotConnection(database=TARGET, tables={"users"}).cursor(), TARGET, empty=True)
    assert db.inventory(SnapshotConnection(database=TARGET, tables=set()).cursor(), TARGET, empty=True)[0] == VERSION
