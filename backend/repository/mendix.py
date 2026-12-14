"""Mendix projects kept in the repository: find each .mpr and analyse its dump-mpr export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.platforms.mendix.detector import detect_mendix_inputs
from backend.platforms.health import low_code_health
from backend.platforms.mendix.service import analyze_model

SKIPPED_DIRECTORIES = {".git", "node_modules", "deployment", "releases", ".mendix-cache"}
EXPORT_SUFFIX = ".json"
PLATFORM_MODULE = "System"


def find_projects(root: Path, exclude_paths: tuple[str, ...] = ()) -> list[str]:
    """Return supported native MPR project paths using the shared detector."""
    return sorted(
        item.path
        for item in detect_mendix_inputs(root, exclude_paths)
        if item.input_type == "mpr"
    )


def _export_for(model: Path, project: str, projects: list[str]) -> tuple[Path | None, str]:
    """A directory holds `<project path>.json` per project; a single file serves a single project."""

    if model.is_dir():
        direct_export = model / project
        candidate = (
            direct_export if project.lower().endswith(".json")
            else model / f"{project}{EXPORT_SUFFIX}"
        )
        return (candidate, "") if candidate.is_file() else (None, "No dump-mpr export was produced for this project.")

    if len(projects) == 1:
        return model, ""

    return None, "One export was supplied for several projects; pass a directory of <project>.mpr.json exports."


def _platform_owned(finding: dict[str, Any]) -> bool:
    """Findings on the System module, which belongs to the Mendix platform and cannot be changed in the app."""
    module = (finding.get("evidence") or {}).get("module")
    return module == PLATFORM_MODULE or str(finding.get("location") or "").startswith(f"{PLATFORM_MODULE}.")


def _repository_finding(finding: dict[str, Any], project: str) -> dict[str, Any]:
    element = str(finding.get("location") or "")
    title = str(finding.get("title") or "")
    return {
        **finding,
        "title": f"{title}: {element}" if element else title,
        "location": project,
        "evidence": {**(finding.get("evidence") or {}), "element": element},
    }


def _load_mendix_export(export: Path) -> dict[str, Any]:
    return analyze_model(json.loads(export.read_text(encoding="utf-8")))


def _repository_model_findings(result: dict[str, Any], project: str) -> list[dict[str, Any]]:
    return [
        _repository_finding(finding, project)
        for finding in result["findings"]
        if not _platform_owned(finding)
    ]


def _model_coverage_limitations(coverage: dict[str, Any]) -> list[str]:
    areas = coverage.get("model_area_coverage") or {}
    return [
        f"{area}: {limitation}"
        for area, details in areas.items()
        for limitation in details.get("limitations", [])
    ]


def _analyse_project(
    project: str, export: Path | None, reason: str,
    diagnostic: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    diagnostic = diagnostic or {}
    entry: dict[str, Any] = {
        "path": project,
        "analyzed": False,
        "status": "analysis_partial",
        "health": {},
    }
    if diagnostic:
        entry["mxbuild"] = diagnostic
    if export is None:
        entry["status"] = diagnostic.get("status", "analysis_partial")
        entry["reason"] = diagnostic.get("reason") or reason
        return entry, []

    try:
        result = _load_mendix_export(export)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        entry["status"] = "invalid_export"
        entry["reason"] = f"Could not analyse the Mendix export: {exc}"
        return entry, []

    findings = _repository_model_findings(result, project)
    coverage = _model_coverage(result["model"])
    coverage_limitations = _model_coverage_limitations(coverage)
    project_health = low_code_health(
        "Mendix",
        result["model"],
        findings,
        {
            "mxbuild": diagnostic,
            "studio_pro_version": diagnostic.get("version", ""),
            "build_status": diagnostic.get("status", ""),
        },
    )
    entry.update(
        health=project_health,
        analyzed=True,
        status="analysis_completed",
        coverage_status="partial" if coverage_limitations else "complete",
        coverage_limitations=coverage_limitations,
        **coverage,
        findings=len(findings),
    )
    return entry, findings


def _model_coverage(model: dict[str, Any]) -> dict[str, Any]:
    microflows = model.get("microflows") or []
    return {
        "modules": len(model.get("modules") or []),
        "entities": len(model.get("entities") or []),
        "pages": len(model.get("pages") or []),
        "microflows": len(microflows),
        "nanoflows": len(model.get("nanoflows") or []),
        "java_action_calls": _java_action_call_count(microflows),
        "element_type_inventory": dict(model.get("element_type_inventory") or {}),
        "element_type_field_inventory": dict(model.get("element_type_field_inventory") or {}),
        "model_area_coverage": dict(model.get("model_area_coverage") or {}),
    }


def _java_action_call_count(microflows: list[Any]) -> int:
    return sum(
        len(flow.get("java_action_calls") or [])
        for flow in microflows
        if isinstance(flow, dict)
    )


_EXPORT_DIAGNOSTIC_STATUSES = {
    "tool_unavailable", "unsupported_version", "build_timeout",
    "build_failed", "analysis_completed",
}


def _parse_export_diagnostic(line: str) -> dict[str, Any] | None:
    try:
        item = json.loads(line)
        if not isinstance(item, dict):
            return None
        project = str(item.get("path") or "")
        status = str(item.get("status") or "")
        if not project or status not in _EXPORT_DIAGNOSTIC_STATUSES:
            return None
        return {
            "path": project,
            "status": status,
            "version": str(item.get("version") or "")[:40],
            "exit_code": item.get("exit_code") if isinstance(item.get("exit_code"), int) else None,
            "reason": str(item.get("reason") or "")[:300],
        }
    except (ValueError, TypeError, AttributeError):
        return None


def _read_export_diagnostics(path: Path | None) -> dict[str, dict[str, Any]]:
    if path is None or not path.is_file():
        return {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    parsed = (_parse_export_diagnostic(line) for line in lines if line.strip())
    return {item["path"]: {key: value for key, value in item.items() if key != "path"}
            for item in parsed if item is not None}


def _export_only_projects(model: Path | None) -> list[str]:
    if model is None:
        return []
    if model.is_file():
        return [model.name] if model.suffix.lower() == ".json" else []
    exports = sorted(model.rglob("*.mpr.json"))
    projects = [path.relative_to(model).as_posix()[:-5] for path in exports]
    if projects:
        return projects
    return [
        name
        for name in ("dump-mpr.json", "mendix-model.json")
        if (model / name).is_file()
    ]


def _project_inputs(root: Path, model: Path | None, exclude_paths: tuple[str, ...]) -> list[str]:
    native = find_projects(root, exclude_paths)
    return native or _export_only_projects(model)


def _project_analysis(
    project: str,
    model: Path | None,
    projects: list[str],
    diagnostics: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    reason = "No dump-mpr export was supplied, so the model was not analysed."
    export = None
    if model is not None:
        export, reason = _export_for(model, project, projects)
    return _analyse_project(project, export, reason, diagnostics.get(project))


def analyse_mendix(
    root: Path, model: Path | None, diagnostics: Path | None = None,
    exclude_paths: tuple[str, ...] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Analyse native projects or supported export-only repositories."""
    projects = _project_inputs(root, model, exclude_paths)
    if not projects:
        return {}, []

    export_diagnostics = _read_export_diagnostics(diagnostics)
    results = [
        _project_analysis(project, model, projects, export_diagnostics)
        for project in projects
    ]
    entries = [item[0] for item in results]
    findings = [finding for _entry, project_findings in results for finding in project_findings]
    all_analyzed = all(entry["analyzed"] for entry in entries)
    summary = {
        "analyzed": all_analyzed,
        "status": "analysis_completed" if all_analyzed else "analysis_partial",
        "projects": entries,
        "findings": len(findings),
    }
    return summary, findings


__all__ = ["analyse_mendix", "find_projects"]
