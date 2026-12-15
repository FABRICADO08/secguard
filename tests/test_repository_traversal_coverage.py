from pathlib import Path

import pytest

from backend.repository.manifests import iter_files


def test_repository_walk_records_default_and_configured_directory_exclusions(tmp_path):
    root = tmp_path / "repository"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.py").write_text("print('ok')", encoding="utf-8")
    (root / "node_modules" / "sample").mkdir(parents=True)
    (root / "node_modules" / "sample" / "index.js").write_text("module.exports = 1", encoding="utf-8")
    (root / "private").mkdir()
    (root / "private" / "notes.txt").write_text("excluded by config", encoding="utf-8")

    coverage = {}
    files = list(iter_files(root, exclude_paths=("private",), coverage=coverage))

    assert [path.relative_to(root).as_posix() for path in files] == ["src/main.py"]
    exclusions = {item["path"]: item["reason"] for item in coverage["excluded_directories"]}
    assert exclusions["node_modules"] == "default_policy_directory"
    assert exclusions["private"] == "configured_exclusion"
    assert coverage["files_visited"] == 1


def test_repository_walk_records_symlink_exclusions(tmp_path):
    root = tmp_path / "repository"
    root.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("outside", encoding="utf-8")
    (root / "linked-file.txt").symlink_to(target)
    (root / "linked-directory").symlink_to(tmp_path, target_is_directory=True)

    coverage = {}
    files = list(iter_files(root, coverage=coverage))

    assert files == []
    assert coverage["excluded_files"] == [
        {"path": "linked-file.txt", "reason": "symlink_file"}
    ]
    assert coverage["excluded_directories"] == [
        {"path": "linked-directory", "reason": "symlink_directory"}
    ]
