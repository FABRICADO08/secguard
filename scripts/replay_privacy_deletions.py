"""Replay unresolved and completed privacy deletion tombstones after restoring a backup."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from backend.privacy.deletion import execute  # noqa: E402


def replay(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    events = payload.get("events", [])
    latest = {}
    for event in events:
        latest[event["request_id"]] = event
    replayable = [event for event in latest.values() if event.get("event") in {"started", "partial", "completed"}]
    results = []
    for event in replayable:
        digest = hashlib.sha256(event["request_id"].encode("utf-8")).hexdigest()[:24]
        request_id = f"restore-{digest}"
        results.append(execute(event["application_id"], request_id, "restore-replay"))
    failures = [result for result in results if result.get("status") != "completed"]
    return {"replayed": len(results), "failed": len(failures), "results": results}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("register", type=Path, help="External JSON register exported before restore")
    args = parser.parse_args(argv)
    result = replay(args.register)
    print(json.dumps(result, indent=2))
    return 1 if result["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
