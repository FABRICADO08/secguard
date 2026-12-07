"""Benchmark secret detection against clean representative repositories and synthetic positives."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.repository.code_secrets import scans_for_secrets
from backend.repository.code_security import analyse_code_security
from backend.repository.manifests import iter_files
from backend.repository.quality import SOURCE_SUFFIXES
from backend.secrets.detection import secret_fingerprint

FIXTURES = ROOT / "tests" / "fixtures" / "repositories"
REPOSITORIES = ("python-flask", "node-api", "monorepo", "offline-python")
# Derive a deterministic test credential at runtime so the benchmark source
# itself never contains a credential-shaped high-entropy literal.
SYNTHETIC_SECRET = base64.urlsafe_b64encode(
    hashlib.sha256(b"secguard synthetic benchmark credential v1").digest()
).decode("ascii").rstrip("=")
PLACEHOLDER = "your_placeholder_token_value_123456"
MAX_SECONDS_PER_REPOSITORY = 10.0


def _eligible_files(root: Path) -> list[Path]:
    suffixes = frozenset(SOURCE_SUFFIXES)
    return [
        path for path in iter_files(root)
        if scans_for_secrets(path.relative_to(root).as_posix(), suffixes)
    ]


def _line_count(paths: list[Path]) -> int:
    total = 0
    for path in paths:
        try:
            total += len(path.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
    return total


def _secret_findings(root: Path):
    return [
        issue for issue in analyse_code_security(root, history=False)
        if issue.rule_id == "REPO-SEC-005"
    ]


def _benchmark_repository(name: str, workspace: Path) -> dict[str, Any]:
    root = workspace / name
    shutil.copytree(FIXTURES / name, root)
    baseline_files = _eligible_files(root)
    baseline_lines = _line_count(baseline_files)
    baseline_findings = _secret_findings(root)
    if baseline_findings:
        raise RuntimeError(f"{name}: clean baseline produced {len(baseline_findings)} secret findings")

    fixture = root / "secguard-benchmark.env"
    fixture.write_text(
        f"service_token={SYNTHETIC_SECRET}\napi_token={PLACEHOLDER}\n",
        encoding="utf-8",
    )
    scanned_files = _eligible_files(root)
    scanned_lines = _line_count(scanned_files)

    started = time.perf_counter()
    findings = _secret_findings(root)
    elapsed = time.perf_counter() - started

    expected = secret_fingerprint(SYNTHETIC_SECRET)
    fingerprints = {str(item.details.get("fingerprint") or "") for item in findings}
    true_positive = int(expected in fingerprints)
    false_positives = len(fingerprints - {expected})
    false_negatives = 1 - true_positive
    precision = true_positive / (true_positive + false_positives) if true_positive + false_positives else 0.0
    false_positive_rate_per_file = false_positives / max(1, len(scanned_files))

    if false_negatives or false_positives:
        raise RuntimeError(
            f"{name}: expected one synthetic positive and zero false positives; "
            f"observed TP={true_positive}, FP={false_positives}, FN={false_negatives}"
        )
    if elapsed > MAX_SECONDS_PER_REPOSITORY:
        raise RuntimeError(f"{name}: secret scan took {elapsed:.2f}s (limit {MAX_SECONDS_PER_REPOSITORY:.2f}s)")

    return {
        "repository": name,
        "files_scanned": len(scanned_files),
        "lines_scanned": scanned_lines,
        "baseline_files": len(baseline_files),
        "baseline_lines": baseline_lines,
        "baseline_false_positives": 0,
        "synthetic_true_positives": true_positive,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": round(precision, 4),
        "false_positive_rate_per_file": round(false_positive_rate_per_file, 6),
        "elapsed_ms": round(elapsed * 1000, 2),
    }


def benchmark() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="secguard-secret-benchmark-") as temporary:
        workspace = Path(temporary)
        results = [_benchmark_repository(name, workspace) for name in REPOSITORIES]

    files_scanned = sum(item["files_scanned"] for item in results)
    lines_scanned = sum(item["lines_scanned"] for item in results)
    true_positives = sum(item["synthetic_true_positives"] for item in results)
    false_positives = sum(item["false_positives"] for item in results)
    false_negatives = sum(item["false_negatives"] for item in results)
    precision = true_positives / (true_positives + false_positives) if true_positives + false_positives else 0.0
    return {
        "benchmark": "secguard-secret-detection/1",
        "repositories": results,
        "aggregate": {
            "repositories": len(results),
            "files_scanned": files_scanned,
            "lines_scanned": lines_scanned,
            "synthetic_true_positives": true_positives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "precision": round(precision, 4),
            "false_positive_rate_per_file": round(false_positives / max(1, files_scanned), 6),
            "elapsed_ms": round(sum(item["elapsed_ms"] for item in results), 2),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional path for the JSON benchmark report.")
    arguments = parser.parse_args()
    report = benchmark()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if arguments.output:
        arguments.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
