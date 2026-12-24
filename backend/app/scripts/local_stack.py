"""Operator-only CLI for the existing local CYBERNEX processes."""
import argparse
import json
import os
from pathlib import Path
import sys

from app import local_supervision as s


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("run", "status", "stop"))
    p.add_argument("--profile", required=True, choices=s.PROFILES)
    p.add_argument("--collector-id", type=int)
    p.add_argument("--network-monitoring", action="store_true")
    return p


def run(args):
    s.require_windows()
    root = Path(__file__).resolve().parents[3]
    store = s.StateStore(s.path_for(root, args.profile, os.environ.get("LOCALAPPDATA")))
    if args.mode != "run":
        if args.collector_id is not None or args.network_monitoring:
            raise s.SupervisionError("Collector options are for run only.")
        result = store.status() if args.mode == "status" else store.stop()
        print(json.dumps(result, indent=2))
        return 0
    s.check_identity(args.profile, s.is_elevated())
    command_map = s.commands(root, args.profile, args.collector_id, args.network_monitoring)
    if not store.lock.acquire():
        raise s.SupervisionError("This profile already has an active supervisor.")
    try:
        s.check_manual_processes(args.profile)
        supervisor = s.Supervisor(args.profile, command_map, store,
                                  collector_id=args.collector_id,
                                  network_monitoring=args.network_monitoring)
        print("CYBERNEX local supervisor:", args.profile, flush=True)
        print("Runtime logs and status:", store.directory, flush=True)
        print("Use status in another terminal; Ctrl+C or stop requests shutdown.", flush=True)
        status = supervisor.run()
        print("Supervisor ended:", supervisor.phase, supervisor.message, flush=True)
        return status
    finally:
        store.lock.release()


def main():
    try:
        return run(parser().parse_args())
    except (s.SupervisionError, OSError) as exc:
        # Do not print command line arguments, environment values or raw logs.
        message = str(exc) if isinstance(exc, s.SupervisionError) else type(exc).__name__
        print("STOP:", message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
