"""First-party code security: injection, unsafe deserialization, weak transport, hard-coded secrets and IaC misconfiguration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.repository.archives import read_mpk_text_members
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
ARCHIVE_SECRET_SUFFIXES = SUFFIXES | frozenset({
    ".json", ".xml", ".html", ".htm", ".yaml", ".yml", ".toml",
    ".properties", ".txt", ".env", ".css", ".scss",
})


def _archive_member_issues(
    relative: str,
    text: str,
    current: set[str],
    secret_config: SecretScanConfig,
) -> list[SecurityIssue]:
    language = SOURCE_SUFFIXES.get(Path(relative).suffix.lower(), "")
    secrets = scans_for_secrets(relative, ARCHIVE_SECRET_SUFFIXES)
    infrastructure = is_infrastructure_file(relative)
    issues = _code_issues(relative, text, language) if language else []
    if infrastructure:
        issues += infrastructure_issues(relative, text)
    if secrets:
        found, values = tree_secrets(relative, text, secret_config)
        issues += found
        current.update(values)
    return issues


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


def _is_source_analysis_target(path: Path, relative: str) -> bool:
    language = SOURCE_SUFFIXES.get(path.suffix.lower(), "")
    return bool(
        (language and not is_test_path(relative))
        or scans_for_secrets(relative, SUFFIXES)
        or is_infrastructure_file(relative)
    )


def _scan_repository_file(
    root: Path,
    path: Path,
    current: set[str],
    searched: set[str],
    secret_config: Any,
    archive_coverage: dict[str, Any],
) -> tuple[list[SecurityIssue], list[str], int]:
    relative = path.relative_to(root).as_posix()
    if path.suffix.lower() == ".mpk":
        members, coverage = read_mpk_text_members(path, relative)
        archive_coverage["archives_scanned"] += coverage["archives_scanned"]
        archive_coverage["archive_members_scanned"] += coverage["members_scanned"]
        archive_coverage["archive_files_skipped"] += coverage["files_skipped"]
        archive_coverage["archive_errors"].extend(
            f"{relative}: {error}" for error in coverage["errors"]
        )
        skipped = [f"{relative}!/{member}" for member in coverage["skipped_members"]]
        findings = [
            issue
            for member in members
            for issue in _archive_member_issues(
                member.path, member.content, current, secret_config
            )
        ]
        return findings, skipped, 0
    if path.stat().st_size > MAX_SOURCE_BYTES and _is_source_analysis_target(path, relative):
        return [], [relative], 1
    return _scan_file(path, relative, current, searched, secret_config), [], 0


def _record_source_coverage(
    source_coverage: dict[str, Any],
    skipped_paths: list[str],
    source_files_eligible: int,
    source_files_analysed: int,
    source_files_skipped: int,
    archive_inputs: int,
    source_analysis_errors: list[dict[str, str]],
    archive_coverage: dict[str, Any],
    traversal_coverage: dict[str, Any],
) -> None:
    files_visited = int(traversal_coverage.get("files_visited") or 0)
    source_coverage.update({
        "status": "partial" if skipped_paths or source_analysis_errors or archive_coverage["archive_errors"] else "completed",
        "source_files_eligible": source_files_eligible,
        "source_files_analysed": source_files_analysed,
        "source_files_not_applicable": max(0, files_visited - source_files_eligible - archive_inputs),
        "source_analysis_errors": source_analysis_errors[:100],
        "source_analysis_errors_omitted": max(0, len(source_analysis_errors) - 100),
        "files_skipped": source_files_skipped + archive_coverage["archive_files_skipped"],
        "max_file_bytes": MAX_SOURCE_BYTES,
        "skipped_paths": skipped_paths[:100],
        "skipped_paths_omitted": max(0, len(skipped_paths) - 100),
        **archive_coverage,
        "repository_traversal": traversal_coverage,
    })


def _scan_repository_input(
    root: Path,
    path: Path,
    current: set[str],
    searched: set[str],
    secret_config: Any,
    archive_coverage: dict[str, Any],
) -> tuple[list[SecurityIssue], list[str], int, bool, bool, str]:
    relative = path.relative_to(root).as_posix()
    is_archive = path.suffix.lower() == ".mpk"
    eligible = not is_archive and _is_source_analysis_target(path, relative)
    try:
        found, skipped, skipped_count = _scan_repository_file(
            root, path, current, searched, secret_config, archive_coverage
        )
    except OSError as error:
        if not (eligible or is_archive):
            return [], [], 0, False, False, ""
        return [], [relative], int(eligible), eligible, is_archive, type(error).__name__
    return found, skipped, skipped_count, eligible, is_archive, ""


def _scan_repository_inputs(
    root: Path,
    exclude_paths: tuple[str, ...],
    current: set[str],
    searched: set[str],
    secret_config: Any,
) -> tuple[list[SecurityIssue], list[str], int, int, int, int, list[dict[str, str]], dict[str, Any], dict[str, Any]]:
    issues: list[SecurityIssue] = []
    skipped_paths: list[str] = []
    source_files_eligible = 0
    source_files_analysed = 0
    source_files_skipped = 0
    archive_inputs = 0
    source_analysis_errors: list[dict[str, str]] = []
    traversal_coverage: dict[str, Any] = {}
    archive_coverage = {
        "archives_scanned": 0,
        "archive_members_scanned": 0,
        "archive_files_skipped": 0,
        "archive_errors": [],
    }
    for path in iter_files(root, exclude_paths=exclude_paths, coverage=traversal_coverage):
        found, skipped, skipped_count, eligible, is_archive, error = _scan_repository_input(
            root, path, current, searched, secret_config, archive_coverage
        )
        issues.extend(found)
        skipped_paths.extend(skipped)
        source_files_skipped += skipped_count
        source_files_eligible += int(eligible)
        archive_inputs += int(is_archive)
        source_files_analysed += int(eligible and skipped_count == 0 and not error)
        if error:
            relative = path.relative_to(root).as_posix()
            source_analysis_errors.append({"path": relative, "error": error})
            if is_archive:
                archive_coverage["archive_files_skipped"] += 1
                archive_coverage["archive_errors"].append(f"{relative}: {error}")
            else:
                source_files_skipped += 1
    return (
        issues, skipped_paths, source_files_eligible, source_files_analysed,
        source_files_skipped, archive_inputs, source_analysis_errors,
        traversal_coverage, archive_coverage,
    )


def analyse_code_security(
    root: Path,
    history: bool | None = None,
    history_coverage: dict[str, Any] | None = None,
    source_coverage: dict[str, Any] | None = None,
    exclude_paths: tuple[str, ...] = (),
) -> list[SecurityIssue]:
    current: set[str] = set()
    searched: set[str] = set()
    secret_config = load_secret_config(root)
    (
        issues, skipped_paths, source_files_eligible, source_files_analysed,
        source_files_skipped, archive_inputs, source_analysis_errors,
        traversal_coverage, archive_coverage,
    ) = _scan_repository_inputs(root, exclude_paths, current, searched, secret_config)

    history_enabled = secret_config.history_enabled if history is None else history
    if history_enabled:
        issues.extend(history_secrets(
            root,
            current,
            lambda relative: _history_eligible(root, relative, searched),
            history_coverage,
            secret_config,
        ))
    elif history_coverage is not None:
        history_coverage.update({
            "status": "disabled",
            "commits_scanned": 0,
            "commit_limit": 0,
            "timed_out": False,
            "shallow_repository": False,
        })
    if source_coverage is not None:
        _record_source_coverage(
            source_coverage,
            skipped_paths,
            source_files_eligible,
            source_files_analysed,
            source_files_skipped,
            archive_inputs,
            source_analysis_errors,
            archive_coverage,
            traversal_coverage,
        )
    return issues
