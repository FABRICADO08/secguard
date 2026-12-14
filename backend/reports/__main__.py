"""Queue a manual weekly digest from the server host."""

from __future__ import annotations

import argparse
import json
import sys

from backend.notifications.service import drain_pending, enqueue_event
from backend.reports.digest import digest_message, digest_rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.reports")
    parser.add_argument("command", choices=["digest"])
    parser.add_argument("--dry-run", action="store_true", help="print the digest instead of queueing it")
    arguments = parser.parse_args(argv)
    message = digest_message(digest_rows())
    if arguments.dry_run:
        print(message.title)
        print(message.plain())
        return 0
    queued = enqueue_event("weekly_digest", message, dedupe_key="manual-digest", force=True)
    if not queued:
        print("No enabled notification channel is configured, or this digest was sent recently.", file=sys.stderr)
        return 2
    deliveries = drain_pending()
    print(json.dumps({"queued_deliveries": queued, "deliveries": deliveries}, sort_keys=True))
    return 1 if deliveries.get("dead") else 0


if __name__ == "__main__":
    sys.exit(main())
