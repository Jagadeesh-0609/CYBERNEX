"""Run from backend with the ordinary application database credential."""
import argparse
from time import sleep

from sqlalchemy.orm import Session

from app.core.database import get_engine
from app.detection import scan
from app.cnx002 import scan_success
from app.windows_rules import scan_windows
from app.network_monitor import scan_ids
from app.threat_intelligence import scan_threats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=300)
    options = parser.parse_args()
    if options.interval < 5:
        parser.error("Interval must be at least 5 seconds")
    engine = get_engine()
    try:
        while True:
            with Session(engine) as db, db.begin():
                result = scan(db, options.threshold, options.seconds)
            print("CNX-001", result, flush=True)
            with Session(engine) as db, db.begin():
                correlated = scan_success(db, options.threshold, options.seconds)
            print("CNX-002", correlated, flush=True)
            with Session(engine) as db, db.begin():
                results = scan_windows(db)
            for rule, counts in results.items():
                print(rule, counts, flush=True)
            with Session(engine) as db, db.begin():
                ids = scan_ids(db)
            print("CNX-007", ids, flush=True)
            with Session(engine) as db, db.begin():
                intel = scan_threats(db)
            print("CNX-008", intel, flush=True)
            if not options.watch:
                break
            sleep(options.interval)
    except KeyboardInterrupt:
        print("Detector stopped.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
