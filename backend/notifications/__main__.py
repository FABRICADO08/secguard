"""Run due notification digests, overdue-objective checks and delivery retries."""

from __future__ import annotations

import argparse
import json
import sys

from backend.notifications.service import process_worker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.notifications")
    parser.add_argument("command", choices=["worker"])
    parser.add_argument("--limit", type=int, default=100, help="Maximum queued deliveries per run.")
    arguments = parser.parse_args(argv)
    if arguments.limit < 1 or arguments.limit > 1000:
        print("--limit must be between 1 and 1000.", file=sys.stderr)
        return 2
    result = process_worker(limit=arguments.limit)
    print(json.dumps(result, sort_keys=True))
    return 1 if result.get("errors") else 0


if __name__ == "__main__":
    sys.exit(main())
