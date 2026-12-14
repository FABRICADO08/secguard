"""Detect Mendix projects and exported model inputs without executing project code.

The detector reads only project metadata. MxBuild execution remains the
responsibility of the bounded adapter/action workflow.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import quote

MINIMUM_STUDIO_PRO = (10, 0, 0)
SKIPPED_DIRECTORIES = frozenset({
    ".git", ".mendix-cache", "deployment", "node_modules", "releases", "vendor",
})
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class MendixInput:
    """One detected Mendix project or dump-mpr JSON export."""

    path: str
    input_type: str
    version: str = ""
    supported: bool | None = None
    status: str = "detected"
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def studio_pro_version(value: str) -> tuple[int, int, int] | None:
    """Extract the semantic Studio Pro version from a product version string."""
    match = _VERSION.match(str(value or "").strip())
    return tuple(int(part) for part in match.groups()) if match else None


def is_supported_studio_pro(value: str) -> bool:
    """SecGuard's declared Mendix support floor is Studio Pro 10.0.0."""
    version = studio_pro_version(value)
    return version is not None and version >= MINIMUM_STUDIO_PRO


def _project_version(project: Path) -> str:
    """Read the MPR product version via SQLite in read-only mode."""
    uri = f"file:{quote(str(project.resolve()))}?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True, timeout=2) as connection:
            row = connection.execute(
                "SELECT _ProductVersion FROM _MetaData LIMIT 1"
            ).fetchone()
    except (OSError, sqlite3.Error, ValueError):
        return ""
    return str(row[0] or "").strip() if row else ""


def _excluded(path: Path, root: Path, excluded: tuple[str, ...]) -> bool:
    relative = path.relative_to(root).as_posix()
    parts = set(path.relative_to(root).parts)
    ignored_directory = bool(parts.intersection(SKIPPED_DIRECTORIES))
    ignored_path = any(
        relative == item.rstrip("/")
        or relative.startswith(item.rstrip("/") + "/")
        for item in excluded
    )
    return ignored_directory or ignored_path


def _project_input(project: Path, label: str) -> MendixInput:
    version = _project_version(project)
    supported = is_supported_studio_pro(version)
    status = "supported" if supported else "unsupported_version" if version else "version_unavailable"
    reason = ""
    if not supported and version:
        reason = "Mendix Studio Pro 10.0.0 or later is required."
    elif not version:
        reason = "The MPR product version could not be read; set mendix-version in the GitHub Action."
    return MendixInput(label, "mpr", version, supported, status, reason)


def _single_input(path: Path) -> MendixInput | None:
    if path.suffix.lower() == ".mpr":
        return _project_input(path, path.name)
    export_name = path.name.lower()
    is_export = export_name.endswith(".mpr.json") or export_name == "dump-mpr.json"
    return MendixInput(path.name, "dump_mpr_json") if is_export else None


def _native_projects(root: Path, excluded: tuple[str, ...]) -> tuple[list[MendixInput], set[str]]:
    projects = []
    paths = set()
    for project in sorted(root.rglob("*.mpr")):
        if not project.is_file() or _excluded(project, root, excluded):
            continue
        relative = project.relative_to(root).as_posix()
        paths.add(relative)
        projects.append(_project_input(project, relative))
    return projects, paths


def _paired_json_exports(root: Path, excluded: tuple[str, ...], native_paths: set[str]) -> list[MendixInput]:
    exports = []
    for export in sorted(root.rglob("*.mpr.json")):
        if not export.is_file() or _excluded(export, root, excluded):
            continue
        relative = export.relative_to(root).as_posix()
        paired_project = relative[:-5]
        if paired_project not in native_paths:
            exports.append(MendixInput(relative, "dump_mpr_json"))
    return exports


def _root_exports(root: Path, excluded: tuple[str, ...], existing: set[str]) -> list[MendixInput]:
    names = ("dump-mpr.json", "mendix-model.json")
    return [
        MendixInput(name, "dump_mpr_json")
        for name in names
        if name not in existing
        and (root / name).is_file()
        and not _excluded(root / name, root, excluded)
    ]


def detect_mendix_inputs(
    source: Path | str,
    exclude_paths: tuple[str, ...] = (),
) -> list[MendixInput]:
    """Detect nested/single MPR projects and recognized dump-mpr JSON exports."""
    path = Path(source).expanduser()
    if not path.exists():
        return []
    if path.is_file():
        detected = _single_input(path)
        return [detected] if detected else []

    root = path.resolve()
    native, native_paths = _native_projects(root, exclude_paths)
    exports = _paired_json_exports(root, exclude_paths, native_paths)
    known = native_paths | {item.path for item in exports}
    exports.extend(_root_exports(root, exclude_paths, known))
    return sorted(native + exports, key=lambda item: item.path)
