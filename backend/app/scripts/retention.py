"""Explicit local archive operations; never deletes or restores live rows."""
import argparse
import json
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.database import get_engine
from app.retention import (DEFAULT_DAYS, DEFAULT_LIMIT, MAX_DAYS, MAX_ROWS, MAX_ID,
                           preview, export_archive, verify_archive, utc_now)


def positive_bounded(value, minimum, maximum):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Expected an integer") from None
    if not minimum <= number <= maximum:
        raise argparse.ArgumentTypeError(f"Expected {minimum}–{maximum}")
    return number


def cutoff_value(value):
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError
        return timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError("Expected ISO timestamp with UTC offset") from None


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    p = sub.add_parser("preview", help="Read-only retention inventory")
    p.add_argument("--days", type=lambda v: positive_bounded(v, 1, MAX_DAYS), default=DEFAULT_DAYS)
    e = sub.add_parser("export", help="Create and verify a local archive copy")
    age = e.add_mutually_exclusive_group()
    age.add_argument("--days", type=lambda v: positive_bounded(v, 1, MAX_DAYS), default=DEFAULT_DAYS)
    age.add_argument("--cutoff-utc", type=cutoff_value, help="Repeat the exact prior export cutoff")
    e.add_argument("--output-dir", required=True)
    e.add_argument("--limit", type=lambda v: positive_bounded(v, 1, MAX_ROWS), default=DEFAULT_LIMIT)
    e.add_argument("--after-id", type=lambda v: positive_bounded(v, 0, MAX_ID), default=0)
    e.add_argument("--through-id", type=lambda v: positive_bounded(v, 0, MAX_ID))
    e.add_argument("--confirm-copy", action="store_true", required=True,
                   help="Authorize local copying of sensitive event data")
    v = sub.add_parser("verify", help="Verify archive offline (no database access)")
    v.add_argument("--archive", required=True)
    return root


def show_manifest(manifest):
    print(json.dumps(manifest.model_dump(mode="json"), indent=2))
    print("ARCHIVE INTEGRITY: PASS")
    print("No database rows changed. Hash verification is not a signature or encryption.")


def main(argv=None):
    args = parser().parse_args(argv)
    engine = None
    try:
        if args.command == "verify":
            show_manifest(verify_archive(args.archive))
            return 0
        if args.command == "export" and args.after_id and (args.cutoff_utc is None or args.through_id is None):
            print("Continuation requires the original --cutoff-utc and --through-id.", file=sys.stderr)
            return 1
        engine = get_engine()
        with Session(engine) as db:
            if args.command == "preview":
                print(json.dumps(preview(db, args.days), default=lambda v:v.isoformat(), indent=2))
                return 0
            now = utc_now()
            cutoff = args.cutoff_utc or now - timedelta(days=args.days)
            result = export_archive(db, args.output_dir, cutoff, limit=args.limit,
                                    after_id=args.after_id, through_id=args.through_id, now=now)
            if result is None:
                print("No eligible events in this scope. No archive created; no database rows changed.")
                return 0
            path, manifest = result
            print("Archive:", path)
            show_manifest(manifest)
            if manifest.next_after_id is not None:
                print("More candidates remain. Use the manifest cutoff_utc, through_id and next_after_id for the next copy.")
        return 0
    except KeyboardInterrupt:
        print("Archive operation interrupted. No database rows changed.", file=sys.stderr)
        return 130
    except Exception as exc:
        # Never print a database exception, JSON validation payload, or raw event.
        print(f"Retention operation stopped ({type(exc).__name__}). Check parameters, database and protected output location.", file=sys.stderr)
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
