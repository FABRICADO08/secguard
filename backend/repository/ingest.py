"""Turn an uploaded repository report into a stored application record."""

from __future__ import annotations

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



def _clean_health_dimension(raw: Any) -> dict[str, Any] | None:
    allowed_statuses = {"measured", "partial", "unavailable"}
    if not isinstance(raw, dict):
        return None
    score = raw.get("score")
    valid_score = score is None or type(score) is int and 0 <= score <= 100
    status = str(raw.get("status") or "")
    if not valid_score or status not in allowed_statuses:
        return None
    clean = {
        "score": score,
        "status": status,
        "formula": str(raw.get("formula") or "")[:500],
        "limitations": [
            str(item)[:300] for item in raw.get("limitations") or []
            if isinstance(item, str)
        ][:30],
    }
    evidence_count = raw.get("evidence_count")
    if type(evidence_count) is int and 0 <= evidence_count <= 100000:
        clean["evidence_count"] = evidence_count
    for key in ("analysed_areas", "assessed_areas"):
        count = raw.get(key)
        if type(count) is int and 0 <= count <= 100000:
            clean[key] = count
    return clean


def _clean_project_health(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or raw.get("platform") != "Mendix":
        return None
    status = str(raw.get("status") or "")
    if status not in {"measured", "partial", "unavailable"}:
        return None
    raw_dimensions = raw.get("dimensions")
    raw_dimensions = raw_dimensions if isinstance(raw_dimensions, dict) else {}
    dimensions = {}
    for name in ("model_security", "model_coverage", "platform_compatibility"):
        clean = _clean_health_dimension(raw_dimensions.get(name))
        if clean:
            dimensions[name] = clean
    comparison = raw.get("comparison")
    comparison = comparison if isinstance(comparison, dict) else {}
    evidence = raw.get("source_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    raw_projects = raw.get("projects")
    raw_projects = raw_projects if isinstance(raw_projects, list) else []
    projects = []
    for item in raw_projects[:50]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        project_health = item.get("health")
        project_health = project_health if isinstance(project_health, dict) else {}
        project_score = project_health.get("score")
        if type(project_score) is not int or not 0 <= project_score <= 100:
            project_score = None
        project_status = project_health.get("status")
        if project_status not in {"measured", "partial", "unavailable"}:
            project_status = "unavailable"
        projects.append({
            "path": item["path"][:300],
            "health": {
                "score": project_score,
                "status": project_status,
                "grade": str(project_health.get("grade") or "")[:2] or None,
            },
        })
    limitations = raw.get("limitations")
    limitations = limitations if isinstance(limitations, list) else []
    rule_ids = evidence.get("rule_ids")
    rule_ids = rule_ids if isinstance(rule_ids, list) else []
    coverage_keys = evidence.get("model_coverage_keys")
    coverage_keys = coverage_keys if isinstance(coverage_keys, list) else []
    export_diagnostics = evidence.get("export_diagnostics")
    export_diagnostics = export_diagnostics if isinstance(export_diagnostics, dict) else {}
    return {
        "score_version": str(raw.get("score_version") or "low-code-health/1")[:40],
        "platform": "Mendix",
        "comparison_group": str(raw.get("comparison_group") or "mendix:version-unverified")[:120],
        "score": raw.get("score") if type(raw.get("score")) is int and 0 <= raw["score"] <= 100 else None,
        "status": status,
        "grade": str(raw.get("grade") or "")[:2] or None,
        "formula": str(raw.get("formula") or "")[:500],
        "dimensions": dimensions,
        "limitations": [str(item)[:300] for item in limitations if isinstance(item, str)][:50],
        "projects": projects,
        "comparison": {
            "allowed": comparison.get("allowed") is True,
            "rule": str(comparison.get("rule") or "")[:300],
        },
        "source_evidence": {
            "finding_count": evidence.get("finding_count") if type(evidence.get("finding_count")) is int else 0,
            "rule_ids": [str(item)[:80] for item in rule_ids if isinstance(item, str)][:100],
            "model_coverage_keys": [str(item)[:120] for item in coverage_keys if isinstance(item, str)][:100],
            "export_diagnostics": {
                "status": str(export_diagnostics.get("status") or "")[:40],
                "format_version": str(export_diagnostics.get("format_version") or "")[:40],
                "warnings": [
                    str(item)[:300]
                    for item in export_diagnostics.get("warnings", [])
                    if isinstance(item, str)
                ][:50] if isinstance(export_diagnostics.get("warnings", []), list) else [],
            },
        },
    }


def _project_health_summaries(raw_projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    summaries = []
    for item in raw_projects[:50]:
        if not isinstance(item, dict):
            continue
        health = item.get("health") if item.get("analyzed") else {}
        health = health if isinstance(health, dict) else {}
        score = health.get("score")
        if type(score) is not int or not 0 <= score <= 100:
            score = None
        status = health.get("status")
        if status not in {"measured", "partial", "unavailable"}:
            status = "unavailable"
        summaries.append({
            "path": str(item.get("path") or "Unknown project")[:300],
            "health": {
                "score": score,
                "status": status,
                "grade": str(health.get("grade") or "")[:2] or None,
            },
        })
    return summaries


def _repository_low_code_health(mendix: dict[str, Any] | None) -> dict[str, Any]:
    raw_projects = (mendix or {}).get("projects", [])
    analysed = [
        {"path": item["path"], "health": item["health"]}
        for item in raw_projects
        if item.get("analyzed") and isinstance(item.get("health"), dict)
    ]
    incomplete = [
        str(item.get("path") or "Unknown project")
        for item in raw_projects
        if not item.get("analyzed")
    ]
    project_summaries = _project_health_summaries(raw_projects)
    if not analysed:
        if not raw_projects:
            return {}
        return {
            "score_version": "low-code-health/1",
            "platform": "Mendix",
            "comparison_group": "mendix:version-unverified",
            "score": None,
            "status": "unavailable",
            "grade": None,
            "formula": "No Mendix project completed model analysis.",
            "dimensions": {},
            "limitations": [
                f"{item.get('path')}: {str(item.get('reason') or 'Model analysis was incomplete.')[:300]}"
                for item in raw_projects
            ][:50],
            "comparison": {"allowed": False, "rule": "A successful model export and measured coverage are required."},
            "projects": project_summaries,
        }
    if len(analysed) == 1:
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
    return {
        "score_version": "low-code-health/1",
        "platform": "Mendix",
        "comparison_group": "mendix:multiple-projects",
        "score": None,
        "status": "partial" if incomplete else "unavailable",
        "grade": None,
        "formula": "No cross-project aggregate is calculated. Review each Mendix model project's score independently.",
        "dimensions": {},
        "limitations": [
            "This repository contains multiple Mendix model projects; scores are retained per project and are not averaged."
        ] + ([f"Unanalysed projects: {', '.join(incomplete[:10])}."] if incomplete else []),
        "comparison": {
            "allowed": False,
            "rule": "Compare each project only with measured Mendix scans from the same comparison group.",
        },
        "projects": project_summaries,
    }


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


def application_from_report(
    report: Any,
    existing: dict[str, Any] | None = None,
) -> tuple[Application, list[dict[str, Any]]]:
    """Validate a scanner report and update the stable application for its repository."""
    repository, name, findings, quality = _validated_report(report)
    mendix = _clean_mendix(report.get("mendix"))
    _check_mendix_findings(findings, mendix)
    scan_status = _validated_scan_status(report)
    provider = "github" if repository.get("provider") == "github" else "repository"
    requested_url = f"{provider}://{name}"
    final_url = str(repository.get("url") or requested_url)
    label = _application_label(repository, name)
    if existing:
        application = Application.from_dict(existing)
        if not repository.get("application_name") and not application_names.name_for(name):
            label = application.name or label
        application.name = label
        application.requested_url = requested_url
        application.final_url = final_url
    else:
        application = Application.create(
            requested_url=requested_url,
            final_url=final_url,
            name=label,
        )
    application.platform = PLATFORM
    application.status = _application_status(scan_status, mendix)
    application.security = _application_security(findings)
    current_repository = _application_repository(report, quality, mendix)
    current_repository["scan_history"] = _scan_history(existing)
    current_repository["scan_id"] = str(uuid4())
    application.repository = current_repository
    application.health = {
        "low_code": _repository_low_code_health(mendix)
    } if mendix else {}
    return application, findings
