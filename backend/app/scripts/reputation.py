"""Optional external reputation worker, separate from detection."""
import argparse
from time import sleep
from sqlalchemy.exc import SQLAlchemyError
from app.core.database import get_engine
from app.reputation import configured_keys, run_once


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--watch",action="store_true")
    args=parser.parse_args()
    keys=configured_keys()
    if not keys:
        print("Reputation disabled: set opt-in and at least one provider key in this process.",flush=True)
        return
    engine=get_engine()
    print("Reputation worker ready; providers:",", ".join(sorted(keys)),flush=True)
    try:
        while True:
            try:
                print("Reputation:",run_once(engine,keys),flush=True)
            except SQLAlchemyError:
                # SQL exceptions can contain query parameters. Log no details.
                print("Reputation: database unavailable; check migration and database service.",flush=True)
            if not args.watch:
                break
            sleep(15)
    except KeyboardInterrupt:
        print("Reputation worker stopped.",flush=True)
    finally:
        engine.dispose()


if __name__=="__main__":
    main()
