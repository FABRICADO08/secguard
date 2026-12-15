"""Deterministic, offline scan-throughput and memory baseline for queue planning."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable

from backend.platforms.mendix.service import analyze_model as analyze_mendix_model
from backend.platforms.outsystems.service import analyze_model as analyze_outsystems_model
from backend.repository.scanner import scan_repository

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _result_summary(result: dict[str, Any]) -> dict[str, Any]:
    model = result.get("model") if isinstance(result.get("model"), dict) else {}
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    modules = model.get("modules") if isinstance(model.get("modules"), list) else []
    coverage = model.get("coverage") if isinstance(model.get("coverage"), dict) else {}
    return {
        "findings": len(findings),
        "modules": len(modules),
        "coverage_status": coverage.get("status") or (
            (model.get("export_diagnostics") or {}).get("status")
            if isinstance(model.get("export_diagnostics"), dict)
            else None
        ),
    }


def _repository_fixture_scan() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="secguard-scan-benchmark-") as directory:
        root = Path(directory)
        (root / "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n", encoding="utf-8")
        (root / "pyproject.toml").write_text(
            "[project]\nname='secguard-benchmark-fixture'\nversion='1.0.0'\n"
            "dependencies=['flask==3.0.0']\n",
            encoding="utf-8",
        )
        for index in range(40):
            (root / f"module_{index:03}.py").write_text(
                f"def handler_{index}(value):\n    return value + {index}\n",
                encoding="utf-8",
            )
        return scan_repository(
            root,
            {"name": "benchmark/secguard-fixture", "provider": "local"},
            offline_mode=True,
            secret_history=False,
        )


def _measure(name: str, operation: Callable[[], dict[str, Any]], repeat: int) -> dict[str, Any]:
    operation()  # warm-up/import cost is reported separately from steady-state samples
    durations: list[float] = []
    peaks: list[int] = []
    summary: dict[str, Any] = {}
    for _ in range(repeat):
        tracemalloc.start()
        started = time.perf_counter()
        result = operation()
        durations.append((time.perf_counter() - started) * 1000)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peaks.append(peak)
        summary = _result_summary(result) if name != "repository_scan" else {
            "findings": len(result.get("findings") or []),
            "dependencies": len(result.get("dependencies") or []),
            "files_visited": (result.get("scan") or {}).get("coverage", {}).get("repository_traversal", {}).get("files_visited"),
            "scan_status": (result.get("scan") or {}).get("status"),
        }
    ordered = sorted(durations)
    p95_index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return {
        "name": name,
        "iterations": repeat,
        "mean_ms": round(statistics.mean(durations), 2),
        "p50_ms": round(statistics.median(durations), 2),
        "p95_ms": round(ordered[p95_index], 2),
        "max_ms": round(max(durations), 2),
        "peak_memory_bytes_max": max(peaks),
        "result_summary": summary,
    }


def build_report(repeat: int) -> dict[str, Any]:
    mendix = _load_fixture("mendix_model.json")
    outsystems = _load_fixture("outsystems_model.json")
    measurements = [
        _measure("mendix_model_analysis", lambda: analyze_mendix_model(mendix), repeat),
        _measure("outsystems_model_analysis", lambda: analyze_outsystems_model(outsystems), repeat),
        _measure("repository_scan", _repository_fixture_scan, repeat),
    ]
    return {
        "benchmark": "secguard.scan-performance-baseline",
        "version": 1,
        "commit": os.environ.get("GITHUB_SHA", "local"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "repeat": repeat,
        "fixture_sizes_bytes": {
            "mendix_model.json": (FIXTURES / "mendix_model.json").stat().st_size,
            "outsystems_model.json": (FIXTURES / "outsystems_model.json").stat().st_size,
            "repository_files": 42,
        },
        "measurements": measurements,
        "limitations": [
            "Deterministic offline fixtures measure relative local execution cost, not production throughput.",
            "tracemalloc reports Python-managed allocations and excludes native/process memory.",
            "Network-bound URL scans, external advisory latency and concurrent multi-tenant load require separate staging tests.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 10:
        parser.error("--repeat must be between 1 and 10")
    report = build_report(args.repeat)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
