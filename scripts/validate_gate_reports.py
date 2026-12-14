"""Fail closed when a pull-request comparison lacks complete, matching scan evidence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _load(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"{label} report is missing: {path}")
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"{label} report cannot be read: {error}")
    if not isinstance(value, dict):
        raise ValueError(f"{label} report must be a JSON object.")
    return value


def validate_report(report: dict[str, Any], label: str, expected_commit: str) -> list[str]:
    problems: list[str] = []
    scan = report.get("scan")
    if not isinstance(scan, dict):
        return [f"{label} report has no scan coverage metadata."]
    if scan.get("status") != "completed":
        problems.append(
            f"{label} scan is {scan.get('status') or 'unknown'}, not completed; "
            "partial or unsupported coverage cannot establish a safe baseline."
        )
    coverage = scan.get("coverage")
    if not isinstance(coverage, dict) or coverage.get("status") != "completed":
        problems.append(f"{label} scan coverage is missing or incomplete.")
    if scan.get("limitations"):
        problems.append(f"{label} scan contains {len(scan['limitations'])} coverage limitation(s).")
    provenance = scan.get("provenance")
    if not isinstance(provenance, dict):
        problems.append(f"{label} scan has no provenance metadata.")
    else:
        actual_commit = str(provenance.get("commit") or "")
        if not actual_commit:
            problems.append(f"{label} scan does not identify the commit it analysed.")
        elif expected_commit and actual_commit.lower() != expected_commit.lower():
            problems.append(
                f"{label} scan analysed {actual_commit[:12]}, expected {expected_commit[:12]}."
            )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head", required=True, type=Path)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--head-commit", required=True)
    parser.add_argument("--base-commit", required=True)
    parser.add_argument("--policy", choices=("fail", "warn"), default="fail")
    args = parser.parse_args(argv)

    try:
        head = _load(args.head, "Head")
        base = _load(args.base, "Base")
        problems = validate_report(head, "Head", args.head_commit)
        problems.extend(validate_report(base, "Base", args.base_commit))
    except ValueError as error:
        problems = [str(error)]

    if problems:
        stream = sys.stderr if args.policy == "fail" else sys.stdout
        print("SecGuard PR gate cannot compare incomplete or stale evidence:", file=stream)
        for problem in problems:
            print(f"- {problem}", file=stream)
        if args.policy == "warn":
            print("::warning::Baseline policy is warn; the comparison was explicitly skipped.")
            return 2
        return 1

    print("SecGuard PR gate evidence verified: complete scans match both PR commits.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
