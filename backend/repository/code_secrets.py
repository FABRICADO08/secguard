"""Hard-coded secrets in the working tree and in git history."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess  # nosec B404 - runs the local git binary with fixed arguments
import threading
from dataclasses import replace
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from backend.repository.code_issues import SecurityIssue, is_test_path
from backend.rules.generic.clientside import SECRET_PATTERNS
from backend.secrets.config import SecretScanConfig, load_secret_config
from backend.secrets.detection import (
    detect_line_secrets,
    secret_fingerprint,
    SecretEvidence,
    secret_issue,
    secret_suppressed as _secret_suppressed,
)

CONFIG_SUFFIXES = frozenset(
    {
        ".env", ".yml", ".yaml", ".json", ".properties", ".xml", ".config",
        ".ini", ".toml", ".cfg", ".conf", ".sh", ".tf", ".tfvars", ".ps1",
    }
)
SKIPPED_SUFFIXES = (".lock", "-lock.json", ".min.js", ".map", ".svg")
HISTORY_COMMITS = 1000
HISTORY_SECONDS = 120


def secret_suppressed(line: str, today=None) -> bool:
    return _secret_suppressed(line, today)


def _custom_patterns(root: Path) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Return compiled custom patterns for callers that only need regex matchers."""
    config = load_secret_config(root)
    return tuple((item.name, item.compiled) for item in config.custom_patterns)


def line_secrets(line: str, config: SecretScanConfig | None = None) -> list[tuple[str, str]]:
    active = config or load_secret_config(Path.cwd())
    return detect_line_secrets(line, SECRET_PATTERNS, active)


def scans_for_secrets(path: str, source_suffixes: set[str] | frozenset[str]) -> bool:
    name = PurePosixPath(path).name.lower()
    if is_test_path(path) or name.endswith(SKIPPED_SUFFIXES):
        return False
    suffix = PurePosixPath(name).suffix
    return suffix in source_suffixes or suffix in CONFIG_SUFFIXES or name.startswith(".env")


def tree_secrets(
    path: str, text: str, config: SecretScanConfig | None = None
) -> tuple[list[SecurityIssue], set[str]]:
    active = config or load_secret_config(Path.cwd())
    issues: list[SecurityIssue] = []
    values: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        for label, value in line_secrets(line, active):
            fingerprint = secret_fingerprint(value)
            if active.is_suppressed("REPO-SEC-005", path, fingerprint):
                continue
            values.add(value)
            issues.append(secret_issue(SecretEvidence("REPO-SEC-005", path, number, label, value)))
    return issues, values


def _git_log(root: Path, max_commits: int = HISTORY_COMMITS) -> subprocess.Popen[str] | None:
    git = shutil.which("git")
    if git is None:
        return None
    return subprocess.Popen(  # nosec B603 - fixed argument list, no shell
        [
            git, "-C", str(root), "log", "-p", "--relative", "--no-color",
            "--no-ext-diff", "--unified=0", f"--max-count={max_commits}",
            "--format=%x00%H %aI", "--", ".",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    )


def _history_issue(state: dict[str, str], label: str, fingerprint: str) -> SecurityIssue:
    return SecurityIssue(
        "REPO-SEC-006",
        state["path"],
        0,
        f"{label} was committed in {state['commit'][:12]} and is still in the git history.",
        details={"kind": label, "commit": state["commit"], "committed_at": state["date"], "fingerprint": fingerprint[:24], "evidence_redacted": True},
    )


def _git_history_info(root: Path, max_commits: int = HISTORY_COMMITS) -> dict[str, Any] | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        inside = subprocess.run(
            [git, "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None
        shallow = subprocess.run(
            [git, "-C", str(root), "rev-parse", "--is-shallow-repository"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        count = subprocess.run(
            [git, "-C", str(root), "rev-list", "--count", f"--max-count={max_commits + 1}", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if shallow.returncode != 0 or count.returncode != 0:
            return {"status": "unavailable", "shallow": False, "commit_count": 0}
        return {
            "status": "available",
            "shallow": shallow.stdout.strip().lower() == "true",
            "commit_count": int(count.stdout.strip() or "0"),
        }
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"status": "unavailable", "shallow": False, "commit_count": 0}


def _history_coverage(
    status: str, shallow: bool = False, commit_limit: int = HISTORY_COMMITS
) -> dict[str, Any]:
    return {
        "status": status,
        "commits_scanned": 0,
        "commit_limit": commit_limit,
        "timed_out": False,
        "shallow_repository": shallow,
    }


def _scan_history_process(
    process: subprocess.Popen[str],
    info: dict[str, Any],
    current: set[str],
    eligible: Callable[[str], bool],
    config: SecretScanConfig,
) -> tuple[list[SecurityIssue], bool, bool]:
    timed_out = threading.Event()

    def terminate() -> None:
        timed_out.set()
        try:
            process.kill()
        except OSError:
            pass

    timer = threading.Timer(config.history_timeout_seconds, terminate)
    timer.start()
    issues: dict[str, SecurityIssue] = {}
    state = {"commit": "", "date": "", "path": ""}
    try:
        if process.stdout is not None:
            for raw in process.stdout:
                _history_line(raw.rstrip("\r\n"), state, issues, current, eligible, config)
    finally:
        timer.cancel()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        return_code = process.wait()
    incomplete = (
        timed_out.is_set()
        or bool(info.get("shallow"))
        or int(info.get("commit_count") or 0) > config.history_max_commits
        or return_code != 0
    )
    return list(issues.values()), incomplete, timed_out.is_set()


def history_secrets(
    root: Path,
    current: set[str],
    eligible: Callable[[str], bool],
    status: dict[str, Any] | None = None,
    config: SecretScanConfig | None = None,
) -> list[SecurityIssue]:
    """Find secrets in recent Git history and report whether history coverage completed."""
    coverage = status if status is not None else {}
    active = config or load_secret_config(root)
    active = replace(
        active,
        history_max_commits=min(active.history_max_commits, HISTORY_COMMITS),
        history_timeout_seconds=min(active.history_timeout_seconds, HISTORY_SECONDS),
    )
    info = _git_history_info(root, active.history_max_commits)
    if info is None:
        coverage.update(_history_coverage("not_applicable", commit_limit=active.history_max_commits))
        return []
    shallow = bool(info.get("shallow"))
    if info.get("status") != "available":
        coverage.update(_history_coverage("unavailable", shallow, active.history_max_commits))
        return []
    process = _git_log(root, active.history_max_commits)
    if process is None or process.stdout is None:
        coverage.update(_history_coverage("unavailable", shallow, active.history_max_commits))
        return []
    issues, incomplete, timed_out = _scan_history_process(process, info, current, eligible, active)
    coverage.update({
        "status": "partial" if incomplete else "completed",
        "commits_scanned": min(int(info.get("commit_count") or 0), active.history_max_commits),
        "commit_limit": active.history_max_commits,
        "timed_out": timed_out,
        "shallow_repository": shallow,
    })
    return issues


def _history_line(
    line: str,
    state: dict[str, str],
    issues: dict[str, SecurityIssue],
    current: set[str],
    eligible: Callable[[str], bool],
    config: SecretScanConfig,
) -> None:
    if line.startswith("\x00"):
        state["commit"], _, state["date"] = line[1:].partition(" ")
    elif line.startswith("+++ "):
        target = line[4:]
        state["path"] = target[2:] if target.startswith("b/") and eligible(target[2:]) else ""
    elif line.startswith("+") and state["path"]:
        for label, value in line_secrets(line[1:], config):
            fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()
            if value not in current and fingerprint not in issues:
                issues[fingerprint] = _history_issue(state, label, fingerprint)
