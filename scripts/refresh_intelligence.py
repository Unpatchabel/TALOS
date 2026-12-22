"""Run from the repository root: python -m scripts.refresh_intelligence [source_id]."""

import argparse
import json
import time

from core.intelligence_feed import FEEDS, refresh_sources


from core.intelligence_feed import DB_PATH
from pathlib import Path
from datetime import datetime,timezone,timedelta

def mark(state,source,minutes):
    path=Path(DB_PATH).with_suffix(".schedule.json")
    path.parent.mkdir(exist_ok=True,parents=True)
    now=datetime.now(timezone.utc)
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(state=state,source=source or "Public feeds",updated=now.isoformat(),
        next_run=(now+timedelta(minutes=minutes)).isoformat() if state=="waiting" else None)),encoding="utf8")
    tmp.replace(path)

def main():
    parser = argparse.ArgumentParser(description="Refresh bounded public intelligence feeds into local SQLite.")
    parser.add_argument("source", nargs="?", choices=list(FEEDS), help="Omit to refresh all public feed endpoints.")
    parser.add_argument("--interval-minutes", type=int, default=0, help="Foreground repeat interval; 0 means run once, minimum 60 otherwise.")
    args = parser.parse_args()
    if args.interval_minutes and args.interval_minutes < 60:
        parser.error("Interval must be at least 60 minutes")
    while True:
        results = refresh_sources([args.source] if args.source else None)
        print(json.dumps(results, indent=2), flush=True)
        if not args.interval_minutes:
            return 1 if any(item["error"] for item in results) else 0
        mark("waiting",args.source,args.interval_minutes)
        try:
            time.sleep(60 * args.interval_minutes)
        finally:
            mark("no pending timer",args.source,0)


if __name__ == "__main__":
    raise SystemExit(main())
