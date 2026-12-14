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


def _scan_status_problem(scan: dict[str, Any], label: str) -> str:
    status = scan.get("status")
    if status == "completed":
        return ""
    return (
        f"{label} scan is {status or 'unknown'}, not completed; "
        "partial or unsupported coverage cannot establish a safe baseline."
    )


def _coverage_problems(scan: dict[str, Any], label: str) -> list[str]:
    coverage = scan.get("coverage")
    if not isinstance(coverage, dict):
        return [f"{label} scan coverage metrics are missing."]
    problems = []
    for key, description in (
        ("unresolved_dependencies", "unresolved dependencies"),
        ("mendix_projects_incomplete", "incomplete Mendix projects"),
        ("unsupported_manifests", "unsupported dependency manifests"),
    ):
        value = coverage.get(key)
        if not isinstance(value, int) or value != 0:
            problems.append(f"{label} scan coverage has missing or non-zero {description}.")
    if coverage.get("advisory_coverage_complete") is not True:
        problems.append(f"{label} scan advisory coverage is incomplete.")
    limitations = scan.get("limitations")
    if limitations:
        count = len(limitations) if isinstance(limitations, list) else 1
        problems.append(f"{label} scan contains {count} coverage limitation(s).")
    return problems


def _provenance_problem(scan: dict[str, Any], label: str, expected_commit: str) -> str:
    provenance = scan.get("provenance")
    if not isinstance(provenance, dict):
        return f"{label} scan has no provenance metadata."
    actual_commit = str(provenance.get("commit") or "")
    if not actual_commit:
        return f"{label} scan does not identify the commit it analysed."
    if expected_commit and actual_commit.lower() != expected_commit.lower():
        return f"{label} scan analysed {actual_commit[:12]}, expected {expected_commit[:12]}."
    return ""


def validate_report(report: dict[str, Any], label: str, expected_commit: str) -> list[str]:
    scan = report.get("scan")
    if not isinstance(scan, dict):
        return [f"{label} report has no scan coverage metadata."]
    problems = []
    status_problem = _scan_status_problem(scan, label)
    if status_problem:
        problems.append(status_problem)
    problems.extend(_coverage_problems(scan, label))
    provenance_problem = _provenance_problem(scan, label, expected_commit)
    if provenance_problem:
        problems.append(provenance_problem)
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
