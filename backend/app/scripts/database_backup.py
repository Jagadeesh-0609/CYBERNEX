"""Windows-friendly operator entry point; no credentials in command arguments."""
import argparse
import getpass
import json
from pathlib import Path
import subprocess
import sys
import warnings

import pymysql

from app import database_backup as db


def secret(prompt):
    # Do not fall back to an echoed password when redirected.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass(prompt)
    if not password:
        raise db.BackupError("Password is required.")
    return password


def report(manifest):
    snap = manifest["snapshot"]
    print(json.dumps({
        "source": manifest["source"], "revision": snap["revision"],
        "mysql_version": snap["mysql_version"], "charset": snap["charset"],
        "collation": snap["collation"], "restore_schema": manifest["restore_schema"],
        "restore_user": "cnxrestore" + manifest["restore_schema"][-12:],
        "dump_bytes": manifest["dump_bytes"], "dump_sha256": manifest["dump_sha256"],
        "table_count": len(snap["tables"]),
        "row_counts": {k: v["rows"] for k, v in snap["tables"].items()},
        "raw_events": snap["raw_events"], "aggregated_events": snap["aggregated_events"],
        "rollup_mismatches": snap["rollup_mismatches"],
    }, indent=2))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("backup", "verify", "restore", "compare", "check-source"))
    p.add_argument("--directory", required=True)
    p.add_argument("--mysql-bin")
    p.add_argument("--source-user", default="root")
    p.add_argument("--port", type=int, default=3306)
    p.add_argument("--confirm-backup", action="store_true")
    return p


def run(args):
    if not 1 <= args.port <= 65535:
        raise db.BackupError("Invalid local MySQL port.")
    if args.mode == "backup":
        if not args.confirm_backup or not args.mysql_bin:
            raise db.BackupError("Supply --confirm-backup and --mysql-bin after stopping CYBERNEX writers.")
        with db.connect(db.SOURCE, args.source_user, secret("Source MySQL password: "), args.port) as conn:
            directory, manifest = db.backup(conn, args.source_user, args.port, args.mysql_bin,
                                            args.directory, Path(__file__).resolve().parents[3])
        print("Backup directory:", directory)
        report(manifest)
        print("BACKUP INTEGRITY: PASS")
        print("Source inventory matched before and after dump. Restore not yet validated.")
        return
    manifest = db.verify(args.directory)
    if args.mode == "verify":
        report(manifest)
        print("BACKUP INTEGRITY: PASS")
        print("Offline byte verification only; not a restore test, signature or encryption.")
        return
    if args.mode == "check-source":
        with db.connect(db.SOURCE, args.source_user, secret("Source MySQL password: "), args.port) as conn:
            db.compare(manifest["snapshot"], db.snapshot(conn, db.SOURCE))
        report(manifest)
        print("SOURCE DATABASE COMPARISON: PASS")
        return
    target = manifest["restore_schema"]
    user = "cnxrestore" + target[-12:]
    if args.mode == "restore":
        if not args.mysql_bin:
            raise db.BackupError("Supply --mysql-bin.")
        print("Isolated target:", target, "Restricted user:", user)
        confirmation = input("Type the exact isolated target schema to authorize restore: ")
        if confirmation != target:
            raise db.BackupError("Restore cancelled.")
        with db.connect(target, user, secret("Restricted restore MySQL password: "), args.port) as conn:
            db.restore(conn, args.directory, user, args.port, args.mysql_bin, confirmation=confirmation)
    else:
        with db.connect(target, user, secret("Restricted restore MySQL password: "), args.port) as conn:
            db.validate_restored(conn, args.directory)
    report(manifest)
    print("ISOLATED RESTORE VALIDATION: PASS")
    print("The application database was not targeted by this operation.")


def main():
    try:
        run(parser().parse_args())
    except (db.BackupError, OSError, ValueError, TypeError, KeyError, EOFError,
            getpass.GetPassWarning, pymysql.MySQLError, subprocess.CalledProcessError) as exc:
        # Do not print database exception payloads, which can contain row data.
        if isinstance(exc, db.BackupError):
            print("STOP:", str(exc), file=sys.stderr)
        else:
            print("STOP: backup or validation failed (" + type(exc).__name__
                  + "). Review local permissions, credentials and MySQL state.", file=sys.stderr)
        print("No automatic retry or database cleanup is performed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
