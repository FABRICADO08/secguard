"""Turn an uploaded repository report into a stored application record."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from uuid import uuid4

from backend.model.application import Application
from backend.platforms.mendix.findings import PLATFORM as MENDIX_PLATFORM
from backend.recommendations import build_recommendations
from backend.repository.findings import PLATFORM, RULE_CATALOGUE, rule_metadata
from backend.repository.scanner import SCHEMA
from backend.risk.scoring import summarize
from backend.rules.base import Finding
from backend.storage import application_names

REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)?$")

class InvalidReportError(ValueError):
    """The uploaded document is not a usable repository report."""


def report_fingerprint(report: dict[str, Any]) -> str:
    """Stable SHA-256 identity for one exact scanner report payload."""
    try:
        canonical = json.dumps(
            report,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise InvalidReportError("The repository report contains non-JSON values.") from error
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_FINDING_FIELDS = ("rule_id", "title", "severity", "description", "recommendation", "confidence", "location", "references", "evidence")


def _clean_finding(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise InvalidReportError("Every finding must be an object.")

    rule_id = raw.get("rule_id")

    metadata = rule_metadata(rule_id)

    if metadata is None:
        raise InvalidReportError(f"Unknown repository rule '{rule_id}'.")

    values = {name: raw.get(name) for name in _FINDING_FIELDS if raw.get(name) is not None}

    if not isinstance(values.get("references", []), list) or not isinstance(values.get("evidence", {}), dict):
        raise InvalidReportError("Finding references must be a list and evidence an object.")

    for name in ("title", "severity", "description", "recommendation", "confidence", "location"):
        if name in values and not isinstance(values[name], str):
            raise InvalidReportError(f"Finding field '{name}' must be a string.")

    # Category, platform, CWE and OWASP mapping are owned by the server;
    # risk is recomputed rather than trusted.
    return Finding(
        **{"title": metadata["title"], "severity": "medium", **values},
        category=metadata["category"],
        platform=metadata["platform"],
        cwe=metadata["cwe"],
        owasp=metadata["owasp"],
    ).to_dict()


def _validated_report(report: Any) -> tuple[dict[str, Any], str, list, dict]:
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        raise InvalidReportError(f"Expected a SecGuard repository report with schema '{SCHEMA}'.")

    repository = report.get("repository")
    if not isinstance(repository, dict):
        raise InvalidReportError("The report has no repository section.")

    name = str(repository.get("name") or "")
    if not REPOSITORY_NAME.match(name):
        raise InvalidReportError("Repository name must look like 'owner/repo'.")

    findings, quality = _validated_findings(report)
    return repository, name, findings, quality


def _validated_findings(report: dict[str, Any]) -> tuple[list, dict]:
    raw_findings = report.get("findings") or []
    quality = report.get("quality") or {}
    if not isinstance(quality, dict):
        raise InvalidReportError("Findings must be lists.")
    raw_quality = quality.get("findings") or []
    if not isinstance(raw_findings, list) or not isinstance(raw_quality, list):
        raise InvalidReportError("Findings must be lists.")
    findings = [_clean_finding(item) for item in raw_findings]
    quality_findings = [_clean_finding(item) for item in raw_quality]
    return findings, {**quality, "findings": quality_findings}


def _application_label(repository: dict[str, Any], name: str) -> str:
    chosen = repository.get("application_name")

    try:
        label = application_names.clean_name(chosen) if chosen else ""
    except ValueError as exc:
        raise InvalidReportError(str(exc)) from exc

    return application_names.name_for(name) or label or name.rsplit("/", 1)[-1]



def _clean_text_list(raw: Any, max_items: int, max_chars: int) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [item[:max_chars] for item in raw if isinstance(item, str)][:max_items]


def _clean_health_score(value: Any) -> int | None:
    if type(value) is int and 0 <= value <= 100:
        return value
    return None


def _clean_health_count(value: Any) -> int | None:
    if type(value) is int and 0 <= value <= 100000:
        return value
    return None


def _clean_health_dimension(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    score = raw.get("score")
    if score is not None and _clean_health_score(score) is None:
        return None
    status = raw.get("status")
    if status not in {"measured", "partial", "unavailable"}:
        return None
    clean = {
        "score": score,
        "status": status,
        "formula": str(raw.get("formula") or "")[:500],
        "limitations": _clean_text_list(raw.get("limitations"), 30, 300),
    }
    evidence_count = _clean_health_count(raw.get("evidence_count"))
    if evidence_count is not None:
        clean["evidence_count"] = evidence_count
    for key in ("analysed_areas", "assessed_areas"):
        count = _clean_health_count(raw.get(key))
        if count is not None:
            clean[key] = count
    return clean


def _clean_health_dimensions(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        return {}
    dimensions = {}
    for name in ("model_security", "model_coverage", "platform_compatibility"):
        clean = _clean_health_dimension(raw.get(name))
        if clean:
            dimensions[name] = clean
    return dimensions


def _clean_project_health_summary(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("path"), str):
        return None
    health = raw.get("health") if raw.get("analyzed") else {}
    health = health if isinstance(health, dict) else {}
    status = health.get("status")
    if status not in {"measured", "partial", "unavailable"}:
        status = "unavailable"
    return {
        "path": raw["path"][:300],
        "health": {
            "score": _clean_health_score(health.get("score")),
            "status": status,
            "grade": str(health.get("grade") or "")[:2] or None,
        },
    }


def _clean_project_health_summaries(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    projects = []
    for item in raw[:50]:
        clean = _clean_project_health_summary(item)
        if clean:
            projects.append(clean)
    return projects


def _clean_health_comparison(raw: Any) -> dict[str, Any]:
    comparison = raw if isinstance(raw, dict) else {}
    return {
        "allowed": comparison.get("allowed") is True,
        "rule": str(comparison.get("rule") or "")[:300],
    }


def _clean_export_diagnostics(raw: Any) -> dict[str, Any]:
    diagnostics = raw if isinstance(raw, dict) else {}
    return {
        "status": str(diagnostics.get("status") or "")[:40],
        "format_version": str(diagnostics.get("format_version") or "")[:40],
        "warnings": _clean_text_list(diagnostics.get("warnings"), 50, 300),
    }


def _clean_health_source_evidence(raw: Any) -> dict[str, Any]:
    evidence = raw if isinstance(raw, dict) else {}
    return {
        "finding_count": _clean_health_count(evidence.get("finding_count")) or 0,
        "rule_ids": _clean_text_list(evidence.get("rule_ids"), 100, 80),
        "model_coverage_keys": _clean_text_list(
            evidence.get("model_coverage_keys"), 100, 120
        ),
        "export_diagnostics": _clean_export_diagnostics(
            evidence.get("export_diagnostics")
        ),
    }


def _clean_project_health(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or raw.get("platform") != "Mendix":
        return None
    status = raw.get("status")
    if status not in {"measured", "partial", "unavailable"}:
        return None
    return {
        "score_version": str(raw.get("score_version") or "low-code-health/1")[:40],
        "platform": "Mendix",
        "comparison_group": str(raw.get("comparison_group") or "mendix:version-unverified")[:120],
        "score": _clean_health_score(raw.get("score")),
        "status": status,
        "grade": str(raw.get("grade") or "")[:2] or None,
        "formula": str(raw.get("formula") or "")[:500],
        "dimensions": _clean_health_dimensions(raw.get("dimensions")),
        "limitations": _clean_text_list(raw.get("limitations"), 50, 300),
        "projects": _clean_project_health_summaries(raw.get("projects")),
        "comparison": _clean_health_comparison(raw.get("comparison")),
        "source_evidence": _clean_health_source_evidence(raw.get("source_evidence")),
    }


def _project_health_summary(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    health = item.get("health") if item.get("analyzed") else {}
    health = health if isinstance(health, dict) else {}
    status = health.get("status")
    if status not in {"measured", "partial", "unavailable"}:
        status = "unavailable"
    return {
        "path": str(item.get("path") or "Unknown project")[:300],
        "health": {
            "score": _clean_health_score(health.get("score")),
            "status": status,
            "grade": str(health.get("grade") or "")[:2] or None,
        },
    }


def _project_health_summaries(raw_projects: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_projects, list):
        return []
    summaries = [
        _project_health_summary(item)
        for item in raw_projects[:50]
    ]
    return [summary for summary in summaries if summary is not None]


def _analysed_mendix_projects(raw_projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"path": item["path"], "health": item["health"]}
        for item in raw_projects
        if isinstance(item, dict)
        and item.get("analyzed")
        and isinstance(item.get("path"), str)
        and isinstance(item.get("health"), dict)
    ]


def _incomplete_mendix_projects(raw_projects: list[dict[str, Any]]) -> list[str]:
    return [
        str(item.get("path") or "Unknown project")
        for item in raw_projects
        if isinstance(item, dict) and not item.get("analyzed")
    ]


def _unavailable_mendix_health(
    raw_projects: list[dict[str, Any]],
    project_summaries: list[dict[str, Any]],
) -> dict[str, Any]:
    limitations = [
        f"{item.get('path')}: {str(item.get('reason') or 'Model analysis was incomplete.')[:300]}"
        for item in raw_projects
        if isinstance(item, dict)
    ][:50]
    return {
        "score_version": "low-code-health/1",
        "platform": "Mendix",
        "comparison_group": "mendix:version-unverified",
        "score": None,
        "status": "unavailable",
        "grade": None,
        "formula": "No Mendix project completed model analysis.",
        "dimensions": {},
        "limitations": limitations,
        "comparison": {
            "allowed": False,
            "rule": "A successful model export and measured coverage are required.",
        },
        "projects": project_summaries,
    }


def _single_mendix_project_health(
    analysed: list[dict[str, Any]],
    incomplete: list[str],
    project_summaries: list[dict[str, Any]],
) -> dict[str, Any]:
    health = dict(analysed[0]["health"])
    if incomplete:
        health["status"] = "partial"
        health["comparison"] = {
            "allowed": False,
            "rule": "The repository contains additional Mendix projects with incomplete scans.",
        }
        health.setdefault("limitations", []).insert(
            0,
            "Other Mendix projects were not analysed: " + ", ".join(incomplete[:10]),
        )
    health["project"] = analysed[0]["path"]
    health["projects"] = project_summaries
    return health


def _multiple_mendix_project_health(
    incomplete: list[str],
    project_summaries: list[dict[str, Any]],
) -> dict[str, Any]:
    limitations = [
        "This repository contains multiple Mendix model projects; scores are retained per project and are not averaged."
    ]
    if incomplete:
        limitations.append(f"Unanalysed projects: {', '.join(incomplete[:10])}.")
    return {
        "score_version": "low-code-health/1",
        "platform": "Mendix",
        "comparison_group": "mendix:multiple-projects",
        "score": None,
        "status": "partial" if incomplete else "unavailable",
        "grade": None,
        "formula": "No cross-project aggregate is calculated. Review each Mendix model project's score independently.",
        "dimensions": {},
        "limitations": limitations,
        "comparison": {
            "allowed": False,
            "rule": "Compare each project only with measured Mendix scans from the same comparison group.",
        },
        "projects": project_summaries,
    }


def _repository_low_code_health(mendix: dict[str, Any] | None) -> dict[str, Any]:
    raw_projects = (mendix or {}).get("projects", [])
    if not isinstance(raw_projects, list) or not raw_projects:
        return {}
    project_summaries = _project_health_summaries(raw_projects)
    analysed = _analysed_mendix_projects(raw_projects)
    incomplete = _incomplete_mendix_projects(raw_projects)
    if not analysed:
        return _unavailable_mendix_health(raw_projects, project_summaries)
    if len(analysed) == 1:
        return _single_mendix_project_health(analysed, incomplete, project_summaries)
    return _multiple_mendix_project_health(incomplete, project_summaries)


def _clean_mendix_project(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
        raise InvalidReportError("Every Mendix project must be an object with a path.")

    clean: dict[str, Any] = {"path": entry["path"][:300], "analyzed": entry.get("analyzed") is True}

    if isinstance(entry.get("reason"), str):
        clean["reason"] = entry["reason"][:500]

    clean.update({key: entry[key] for key in ("modules", "entities", "findings") if type(entry.get(key)) is int})
    health = _clean_project_health(entry.get("health"))
    if health:
        clean["health"] = health

    return clean


def _clean_mendix(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("projects"), list):
        return None

    projects = [_clean_mendix_project(entry) for entry in raw["projects"]]

    if not projects:
        return None

    return {"analyzed": all(item["analyzed"] for item in projects), "projects": projects}


def _check_mendix_findings(findings: list[dict[str, Any]], mendix: dict[str, Any] | None) -> None:
    analysed = {item["path"] for item in (mendix or {}).get("projects", []) if item["analyzed"]}

    for finding in findings:
        if finding.get("platform") == MENDIX_PLATFORM and finding.get("location") not in analysed:
            raise InvalidReportError("Mendix findings must belong to an analysed Mendix project in the report.")


def _validated_scan_status(report: dict[str, Any]) -> str:
    """Only successful or explicitly partial reports may become stored scans."""
    scan = report.get("scan") if isinstance(report.get("scan"), dict) else {}
    status = str(scan.get("status") or "completed").lower()
    if status in {"failed", "cancelled", "unsupported"}:
        raise InvalidReportError(
            f"A {status} repository scan cannot be ingested as a completed result."
        )
    if status not in {"completed", "partial"}:
        raise InvalidReportError("The repository report has an unknown scan status.")
    return status


def _application_security(findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        **summarize(findings),
        "findings": findings,
        "recommendations": build_recommendations(findings),
        "rules_evaluated": len(RULE_CATALOGUE),
        "rule_errors": [],
    }


def _application_repository(
    report: dict[str, Any], quality: dict[str, Any], mendix: dict[str, Any] | None
) -> dict[str, Any]:
    keys = (
        "schema", "generated_at", "scan", "repository", "statistics",
        "dependencies", "vulnerabilities", "advisory_sources", "licenses",
        "freshness", "health", "maintainability", "supply_chain",
        "license_policy", "license_policy_config",
    )
    repository = {key: report.get(key) for key in keys}
    repository["quality"] = {
        "metrics": quality.get("metrics") or {},
        "hotspots": quality.get("hotspots") or [],
        "refactoring": (
            quality.get("refactoring")
            if isinstance(quality.get("refactoring"), dict)
            else None
        ),
        "findings": quality["findings"],
    }
    if mendix:
        repository["mendix"] = mendix
    return repository


def _application_status(
    scan_status: str, mendix: dict[str, Any] | None
) -> str:
    incomplete_mendix = bool(mendix and not mendix["analyzed"])
    return "partial" if scan_status == "partial" or incomplete_mendix else "analyzed"


def _scan_history_snapshot(existing: dict[str, Any], previous_repository: dict[str, Any]) -> dict[str, Any] | None:
    if not previous_repository:
        return None
    previous_security = existing.get("security") or {}
    snapshot_repository = {
        key: previous_repository.get(key)
        for key in ("repository", "scan", "health", "maintainability")
    }
    return {
        "id": existing.get("id"),
        "scan_id": previous_repository.get("scan_id") or existing.get("id"),
        "updated_at": existing.get("updated_at"),
        "status": existing.get("status"),
        "repository": snapshot_repository,
        "scan": snapshot_repository.get("scan") or {},
        "maintainability": snapshot_repository.get("maintainability") or {},
        "health": snapshot_repository.get("health") or {},
        "severity_counts": previous_security.get("severity_counts") or {},
    }


def _scan_history(existing: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not existing:
        return []
    previous_repository = existing.get("repository") or {}
    history = list(previous_repository.get("scan_history") or [])
    snapshot = _scan_history_snapshot(existing, previous_repository)
    if snapshot is not None:
        history.append(snapshot)
    return history[-50:]


def _completed_report_replay(
    existing: dict[str, Any] | None,
    fingerprint: str,
    findings: list[dict[str, Any]],
):
    if not existing:
        return None
    previous_repository = existing.get("repository") or {}
    same_report = previous_repository.get("upload_fingerprint") == fingerprint
    if not same_report or previous_repository.get("upload_complete") is not True:
        return None
    application = Application.from_dict(existing)
    application.repository["_upload_replay"] = True
    return application, findings


def _application_for_report(
    repository: dict[str, Any],
    name: str,
    existing: dict[str, Any] | None,
    requested_url: str,
    final_url: str,
) -> Application:
    label = _application_label(repository, name)
    if not existing:
        return Application.create(
            requested_url=requested_url,
            final_url=final_url,
            name=label,
        )

    application = Application.from_dict(existing)
    if not repository.get("application_name") and not application_names.name_for(name):
        label = application.name or label
    application.name = label
    application.requested_url = requested_url
    application.final_url = final_url
    return application


def _repository_report_state(
    report: dict[str, Any],
    quality: dict[str, Any],
    mendix: dict[str, Any] | None,
    existing: dict[str, Any] | None,
    fingerprint: str,
) -> dict[str, Any]:
    previous_repository = (existing or {}).get("repository") or {}
    retrying = bool(
        existing
        and previous_repository.get("upload_fingerprint") == fingerprint
        and previous_repository.get("upload_complete") is not True
    )
    history = (
        list(previous_repository.get("scan_history") or [])
        if retrying else _scan_history(existing)
    )
    scan_id = (
        str(previous_repository.get("scan_id") or existing.get("id"))
        if retrying else str(uuid4())
    )
    return {
        **_application_repository(report, quality, mendix),
        "scan_history": history,
        "scan_id": scan_id,
        "upload_fingerprint": fingerprint,
        "upload_complete": False,
    }


def application_from_report(
    report: Any,
    existing: dict[str, Any] | None = None,
) -> tuple[Application, list[dict[str, Any]]]:
    """Validate a scanner report and update the stable application for its repository."""
    repository, name, findings, quality = _validated_report(report)
    fingerprint = report_fingerprint(report)
    replay = _completed_report_replay(existing, fingerprint, findings)
    if replay is not None:
        return replay

    mendix = _clean_mendix(report.get("mendix"))
    _check_mendix_findings(findings, mendix)
    scan_status = _validated_scan_status(report)
    provider = "github" if repository.get("provider") == "github" else "repository"
    requested_url = f"{provider}://{name}"
    final_url = str(repository.get("url") or requested_url)

    application = _application_for_report(
        repository, name, existing, requested_url, final_url
    )
    application.platform = PLATFORM
    application.status = _application_status(scan_status, mendix)
    application.security = _application_security(findings)
    application.repository = _repository_report_state(
        report, quality, mendix, existing, fingerprint
    )
    application.health = {
        "low_code": _repository_low_code_health(mendix)
    } if mendix else {}
    return application, findings
