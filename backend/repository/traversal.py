"""Bounded repository traversal and an explicit ledger of excluded inputs."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

SKIPPED_DIRECTORIES = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "bower_components", "site-packages", "__pycache__", "dist", "build",
    "vendor", ".tox", ".mypy_cache", ".pytest_cache", "target", "obj",
    ".gradle", ".build", ".dart_tool", "Pods",
})
MAX_REPOSITORY_FILES = 50_000
MAX_REPOSITORY_DEPTH = 40


class RepositoryScanLimitError(RuntimeError):
    """The repository exceeded a documented traversal or input safety limit."""


def _walk_error(error: OSError) -> None:
    reason = error.strerror or type(error).__name__
    raise RepositoryScanLimitError(f"Repository traversal failed: {reason}.")


def _excluded(relative: str, exclude_paths: tuple[str, ...]) -> bool:
    normalized = relative.strip("/").replace("\\", "/")
    return any(
        normalized == excluded or normalized.startswith(excluded + "/")
        for excluded in exclude_paths if excluded
    )


def _directory_exclusion_reason(
    current_path: Path, name: str, relative_dir: str, exclude_paths: tuple[str, ...]
) -> str:
    candidate = (Path(relative_dir) / name).as_posix()
    directory = current_path / name
    if name in SKIPPED_DIRECTORIES:
        return "default_policy_directory"
    if directory.is_symlink():
        return "symlink_directory"
    if _excluded(candidate, exclude_paths):
        return "configured_exclusion"
    return ""


def _walkable_directories(
    current_path: Path,
    directories: list[str],
    relative_dir: str,
    exclude_paths: tuple[str, ...],
    coverage: dict[str, Any] | None,
) -> list[str]:
    visit = []
    for name in sorted(directories):
        reason = _directory_exclusion_reason(current_path, name, relative_dir, exclude_paths)
        if reason:
            if coverage is not None:
                path = (Path(relative_dir) / name).as_posix()
                coverage["excluded_directories"].append({"path": path, "reason": reason})
        else:
            visit.append(name)
    return visit


def _record_symlink_file(path: Path, root: Path, coverage: dict[str, Any] | None) -> bool:
    if not path.is_symlink():
        return False
    if coverage is not None:
        coverage["excluded_files"].append({
            "path": path.relative_to(root).as_posix(), "reason": "symlink_file"
        })
    return True


def _enforce_depth_limit(depth: int, directories: list[str], max_depth: int) -> None:
    if depth >= max_depth and directories:
        raise RepositoryScanLimitError(
            f"Repository exceeds the maximum directory depth of {max_depth}.",
        )


def _record_regular_file(
    path: Path, root: Path, count: int, max_files: int, coverage: dict[str, Any] | None
) -> tuple[int, bool]:
    if _record_symlink_file(path, root, coverage):
        return count, False
    count += 1
    if count > max_files:
        raise RepositoryScanLimitError(
            f"Repository exceeds the maximum of {max_files} files.",
        )
    if coverage is not None:
        coverage["files_visited"] = count
    return count, True


def iter_files(
    root: Path,
    exclude_paths: tuple[str, ...] = (),
    coverage: dict[str, Any] | None = None,
    max_files: int = MAX_REPOSITORY_FILES,
    max_depth: int = MAX_REPOSITORY_DEPTH,
):
    """Yield repository files and optionally record every traversal policy exclusion."""
    root = Path(root).resolve()
    count = 0
    if coverage is not None:
        coverage.setdefault("excluded_directories", [])
        coverage.setdefault("excluded_files", [])
    for current, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=_walk_error
    ):
        current_path = Path(current)
        relative_dir = current_path.relative_to(root).as_posix()
        depth = len(current_path.relative_to(root).parts)
        directories[:] = _walkable_directories(
            current_path, directories, relative_dir, exclude_paths, coverage
        )
        _enforce_depth_limit(depth, directories, max_depth)
        for filename in sorted(filenames):
            count, include = _record_regular_file(
                current_path / filename, root, count, max_files, coverage
            )
            if include:
                yield current_path / filename
