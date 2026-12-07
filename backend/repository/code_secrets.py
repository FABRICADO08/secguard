"""Hard-coded secrets in the working tree and in git history."""

from __future__ import annotations

import shutil
import subprocess  # nosec B404 - runs the local git binary with fixed arguments
import threading
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from backend.repository.code_issues import SecurityIssue, is_test_path
from backend.rules.generic.clientside import SECRET_PATTERNS
from backend.secrets.config import SecretScanConfig, load_secret_config
from backend.secrets.detection import (
    detect_line_secrets,
    secret_fingerprint,
    secret_issue,
    secret_suppressed,
)

CONFIG_SUFFIXES = frozenset(
    {".env", ".yml", ".yaml", ".json", ".properties", ".xml", ".config", ".ini", ".toml", ".cfg", ".conf", ".sh", ".tf", ".tfvars", ".ps1"}
)
SKIPPED_SUFFIXES = (".lock", "-lock.json", ".min.js", ".map", ".svg")
HISTORY_COMMITS = 1000
HISTORY_SECONDS = 120
def line_secrets(line: str, config: SecretScanConfig | None = None) -> list[tuple[str, str]]:
    active = config or load_secret_config(Path.cwd())
    return detect_line_secrets(line, SECRET_PATTERNS, active)


def scans_for_secrets(path: str, source_suffixes: set[str] | frozenset[str]) -> bool:
    name = PurePosixPath(path).name.lower()
    if is_test_path(path) or name.endswith(SKIPPED_SUFFIXES):
        return False
    suffix = PurePosixPath(name).suffix
    return suffix in source_suffixes or suffix in CONFIG_SUFFIXES or name.startswith(".env")


def secret_suppressed(line: str, today: date | None = None) -> bool:
    """Only honour secret suppressions with a reason and a future expiry date."""
    match = re.search(
        r"secguard-secret-ignore\s+expires=(\d{4}-\d{2}-\d{2})\s+reason=(.{10,})$",
        line,
        re.IGNORECASE,
    )
    if not match:
        return False
    try:
        expiry = date.fromisoformat(match.group(1))
    except ValueError:
        return False
    return expiry >= (today or date.today())


def line_secrets(line: str, custom_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()) -> list[tuple[str, str]]:
    if secret_suppressed(line):
        return []
    found = []
    for label, pattern in (*SECRET_PATTERNS, *custom_patterns):
        for match in pattern.finditer(line):
            if not is_placeholder(match.group(0)):
                found.append((label, match.group(0)))
    found.extend(_entropy_candidates(line))
    return found


def tree_secrets(path: str, text: str, custom_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()) -> tuple[list[SecurityIssue], set[str]]:
    issues: list[SecurityIssue] = []
    values: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        for label, value in line_secrets(line, custom_patterns):
            values.add(value)
            issues.append(
                SecurityIssue("REPO-SEC-005", path, number, f"{label} is written into the source.",
                              details={"kind": label})
            )
    return issues, values


def _git_log(root: Path) -> subprocess.Popen[str] | None:
    git = shutil.which("git")
    if git is None:
        return None
    return subprocess.Popen(  # nosec B603 - fixed argument list, no shell
        [git, "-C", str(root), "log", "-p", "--relative", "--no-color", "--no-ext-diff", "--unified=0",
         f"--max-count={HISTORY_COMMITS}", "--format=%x00%H %aI", "--", "."],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace",
    )


def _history_issue(state: dict[str, str], label: str) -> SecurityIssue:
    return SecurityIssue(
        "REPO-SEC-006", state["path"], 0,
        f"{label} was committed in {state['commit'][:12]} and is still in the git history.",
        details={"kind": label, "commit": state["commit"], "committed_at": state["date"]},
    )


def _git_history_info(root: Path) -> dict[str, Any] | None:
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
            [git, "-C", str(root), "rev-list", "--count", f"--max-count={HISTORY_COMMITS + 1}", "HEAD"],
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


def _history_coverage(status: str, shallow: bool = False) -> dict[str, Any]:
    return {
        "status": status,
        "commits_scanned": 0,
        "commit_limit": HISTORY_COMMITS,
        "timed_out": False,
        "shallow_repository": shallow,
    }


def _scan_history_process(
    process: subprocess.Popen[str],
    info: dict[str, Any],
    current: set[str],
    eligible: Callable[[str], bool],
    custom_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (),
) -> tuple[list[SecurityIssue], bool, bool]:
    timed_out = threading.Event()

    def terminate() -> None:
        timed_out.set()
        try:
            process.kill()
        except OSError:
            pass

    timer = threading.Timer(HISTORY_SECONDS, terminate)
    timer.start()
    issues: dict[str, SecurityIssue] = {}
    state = {"commit": "", "date": "", "path": ""}
    try:
        if process.stdout is not None:
            for raw in process.stdout:
                _history_line(raw.rstrip("\r\n"), state, issues, current, eligible, custom_patterns)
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
        or int(info.get("commit_count") or 0) > HISTORY_COMMITS
        or return_code != 0
    )
    return list(issues.values()), incomplete, timed_out.is_set()


def history_secrets(
    root: Path,
    current: set[str],
    eligible: Callable[[str], bool],
    status: dict[str, Any] | None = None,
    custom_patterns: tuple[tuple[str, re.Pattern[str]], ...] | None = None,
) -> list[SecurityIssue]:
    """Find secrets in recent Git history and report whether history coverage completed."""
    coverage = status if status is not None else {}
    custom_patterns = custom_patterns if custom_patterns is not None else _custom_patterns(root)
    info = _git_history_info(root)
    if info is None:
        coverage.update(_history_coverage("not_applicable"))
        return []
    shallow = bool(info.get("shallow"))
    if info.get("status") != "available":
        coverage.update(_history_coverage("unavailable", shallow))
        return []
    process = _git_log(root)
    if process is None or process.stdout is None:
        coverage.update(_history_coverage("unavailable", shallow))
        return []
    issues, incomplete, timed_out = _scan_history_process(process, info, current, eligible, custom_patterns)
    coverage.update({
        "status": "partial" if incomplete else "completed",
        "commits_scanned": min(int(info.get("commit_count") or 0), HISTORY_COMMITS),
        "commit_limit": HISTORY_COMMITS,
        "timed_out": timed_out,
        "shallow_repository": shallow,
    })
    return issues

def _history_line(line, state, issues, current, eligible, custom_patterns=()) -> None:
    if line.startswith("\x00"):
        state["commit"], _, state["date"] = line[1:].partition(" ")
    elif line.startswith("+++ "):
        target = line[4:]
        state["path"] = target[2:] if target.startswith("b/") and eligible(target[2:]) else ""
    elif line.startswith("+") and state["path"]:
        for label, value in line_secrets(line[1:], custom_patterns):
            fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()
            if value not in current and fingerprint not in issues:
                issues[fingerprint] = _history_issue(state, label)
