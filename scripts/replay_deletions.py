#!/usr/bin/env python3
"""Replay the external privacy-deletion tombstone ledger after restoring a backup."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from backend.storage import deletion, scans


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not args.ledger.is_file():
        parser.error("The separately backed-up external deletion ledger is required.")
    if not args.data_dir.is_dir():
        parser.error("The restored data directory must exist before tombstone replay.")
    scans.APPLICATIONS_DIR = args.data_dir.resolve() / "applications"
    results = deletion.replay_ledger(args.ledger, args.data_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps({"status": "passed", "replayed": len(results)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
