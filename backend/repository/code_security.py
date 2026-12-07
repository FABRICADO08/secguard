"""First-party code security: injection, unsafe deserialization, weak transport, hard-coded secrets and IaC misconfiguration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.repository.code_issues import SecurityIssue, is_test_path
from backend.repository.code_patterns import pattern_issues
from backend.repository.code_python import python_issues
from backend.repository.code_secrets import (
    history_secrets,
    scans_for_secrets,
    tree_secrets,
)
from backend.repository.iac import infrastructure_issues, is_infrastructure_file
from backend.repository.manifests import iter_files
from backend.repository.quality import MAX_SOURCE_BYTES, SOURCE_SUFFIXES
from backend.secrets.config import SecretScanConfig, load_secret_config

SUFFIXES = frozenset(SOURCE_SUFFIXES)


def _code_issues(relative: str, text: str, language: str) -> list[SecurityIssue]:
    if is_test_path(relative):
        return []
    return python_issues(relative, text) if language == "Python" else pattern_issues(relative, text, language)


def _scan_file(
    path: Path,
    relative: str,
    current: set[str],
    searched: set[str],
    secret_config: SecretScanConfig,
) -> list[SecurityIssue]:
    language = SOURCE_SUFFIXES.get(path.suffix.lower(), "")
    secrets = scans_for_secrets(relative, SUFFIXES)
    infrastructure = is_infrastructure_file(relative)
    if not (language or secrets or infrastructure) or path.stat().st_size > MAX_SOURCE_BYTES:
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    issues = _code_issues(relative, text, language) if language else []
    if infrastructure:
        issues += infrastructure_issues(relative, text)
    if secrets:
        searched.add(relative)
        found, values = tree_secrets(relative, text, secret_config)
        issues += found
        current.update(values)
    return issues


def _history_eligible(root: Path, relative: str, searched: set[str]) -> bool:
    """Deleted files are eligible; files still present only when their contents were searched."""
    if relative in searched:
        return True
    return scans_for_secrets(relative, SUFFIXES) and not (root / relative).exists()


def analyse_code_security(
    root: Path,
    history: bool | None = None,
    history_coverage: dict[str, Any] | None = None,
) -> list[SecurityIssue]:
    current: set[str] = set()
    searched: set[str] = set()
    secret_config = load_secret_config(root)
    issues: list[SecurityIssue] = []
    for path in iter_files(root):
        issues += _scan_file(
            path,
            path.relative_to(root).as_posix(),
            current,
            searched,
            secret_config,
        )
    history_enabled = secret_config.history_enabled if history is None else history
    if history_enabled:
        issues += history_secrets(
            root,
            current,
            lambda relative: _history_eligible(root, relative, searched),
            history_coverage,
            secret_config,
        )
    elif history_coverage is not None:
        history_coverage.update({
            "status": "disabled",
            "commits_scanned": 0,
            "commit_limit": 0,
            "timed_out": False,
            "shallow_repository": False,
        })
    return issues
