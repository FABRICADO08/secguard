"""Hybrid application and scan-target API.

Each target creates an independent scan record. The parent stores target
state and child references; findings are never collapsed across sources.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from flask import jsonify, request

from backend.config.observability import current_request_id

from backend.config import settings
from backend.model.application import Application
from backend.model.normalized import platform_model_statistics
from backend.platforms.errors import EmptyModelError, UnsupportedModelVersionError
from backend.platforms.health import low_code_health
from backend.platforms.mendix.findings import RULE_CATALOGUE as MENDIX_RULES
from backend.platforms.mendix.service import analyze_model as analyze_mendix_model
from backend.platforms.outsystems.findings import RULE_CATALOGUE as OUTSYSTEMS_RULES
from backend.platforms.outsystems.service import (
    MalformedOutSystemsExportError,
    analyze_model as analyze_outsystems_model,
)
from backend.portfolio.correlation import correlate_target_findings
from backend.portfolio.scan_targets import (
    create_target,
    hydrate_targets,
    record_target_result,
    target_summary,
    update_target,
)
from backend.recommendations import build_recommendations
from backend.risk.scoring import summarize
from backend.security import github_auth, github_oidc
from backend.security.auth import SCAN, require_api_token, request_is_authorized
from backend.security.rate_limit import rate_limited
from backend.security.targets import assert_target_allowed
from backend.storage.findings import load_findings, save_findings
from backend.storage.scans import (
    application_exists,
    list_applications,
    load_application,
    save_application,
)
from backend.tickets import sync as ticket_sync

_NAME = re.compile(r"^[^<>\r\n]{1,120}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _metric_outcome(status: object) -> str:
    value = str(status or "").lower()
    if value in {"completed", "complete", "analyzed", "success", "succeeded"}:
        return "completed"
    if value in {"partial", "certificate_rejected"}:
        return "partial"
    if value == "unsupported":
        return "unsupported"
    if value in {"failed", "error"}:
        return "failed"
    if value in {"running", "pending", "accepted"}:
        return "accepted"
    if value == "cancelled":
        return "cancelled"
    return "failed"


def _authorized() -> bool:
    """Allow a signed-in GitHub user or an explicit scan-scoped API identity."""
    try:
        return github_auth.current_user() is not None or request_is_authorized(SCAN)
    except Exception:
        return False


def _application(application_id: str) -> dict[str, Any] | None:
    if not application_exists(application_id):
        return None
    return load_application(application_id)


def _save_parent(application: dict[str, Any]) -> dict[str, Any]:
    targets = hydrate_targets(application)
    summary = target_summary(targets)
    application["scan_targets"] = targets
    application["target_summary"] = summary
    if str(application.get("platform") or "").lower() == "hybrid" or len(targets) > 1:
        application["platform"] = "Hybrid"
        application["status"] = summary["status"]
    application["updated_at"] = _now()
    save_application(application)
    return summary


def _authorized_parent(application_id):
    if not _authorized():
        return None, _unauthorized()
    parent = _application(application_id)
    if parent is None:
        return None, _parent_error(application_id)
    return parent, None


def _not_found(message: str):
    return jsonify({"success": False, "error": message}), 404


def _unauthorized():
    return jsonify({
        "success": False,
        "error": "Sign in or provide a scan-scoped API key.",
    }), 401


def _repository_target_access(source: str):
    """Require an authorized GitHub repository and an installed trusted workflow."""
    user = github_auth.current_user()
    if user is None:
        return None, (
            jsonify({"success": False, "error": "Sign in with GitHub to manage repository targets."}),
            401,
        )
    repository = user.repositories.get(source.lower())
    if repository is None:
        return None, _not_found("This repository is not accessible to the signed-in GitHub account.")
    if not repository.get("can_trigger"):
        return None, (
            jsonify({"success": False, "error": "Repository targets require GitHub write access."}),
            403,
        )
    if not github_oidc.repository_is_trusted(repository["name"]):
        return None, (
            jsonify({
                "success": False,
                "error": "Register this repository in SecGuard and install its SecGuard workflow before adding it as a hybrid target.",
            }),
            409,
        )
    return (user, repository), None


def _target_for(application: dict[str, Any], target_id: str):
    return next(
        (item for item in hydrate_targets(application) if item.get("id") == target_id),
        None,
    )


def _model_type(target: dict[str, Any]) -> str:
    return "Mendix" if target.get("type") == "mendix" else "OutSystems"


def _model_analyzer(platform: str):
    if platform == "Mendix":
        return analyze_mendix_model, MENDIX_RULES
    return analyze_outsystems_model, OUTSYSTEMS_RULES


def _analyze_model_document(platform: str, document: dict[str, Any]):
    analyzer, rules = _model_analyzer(platform)
    try:
        return analyzer(document), rules
    except UnsupportedModelVersionError as error:
        raise ValueError("Unsupported OutSystems export version. Supported format versions are 1 and 1.0.") from error
    except EmptyModelError as error:
        raise ValueError(str(error)) from error


def _safe_model_name(payload: dict[str, Any], target: dict[str, Any]) -> str:
    value = str(payload.get("name") or target.get("source") or f"{target['type']}-model.json")
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    safe = "".join(char for char in name if char.isprintable() and char not in "<>\"'&")
    return safe[:128]


def _new_model_application(parent, target, platform, result, rules, name):
    findings = result["findings"]
    application = Application.create(
        requested_url=f"{platform.lower()}-model://{name or target['id']}",
        final_url=f"{platform.lower()}-model://{name or target['id']}",
        name=f"{parent.get('name') or 'Hybrid application'} · {platform}",
    )
    application.set_platform(platform)
    application.model = result["model"]
    application.security = {
        **summarize(findings),
        "findings": findings,
        "recommendations": build_recommendations(findings),
        "rules_evaluated": len(rules),
        "rule_errors": [],
    }
    return application, findings


def _model_provenance(parent, target, name):
    return {
        "parent_application_id": parent["id"],
        "target_id": target["id"],
        "target_type": target["type"],
        "source": target["source"],
        "model_name": name,
        "uploaded_at": _now(),
    }


def _persist_model_application(application, findings, provenance):
    application.status = (
        "partial"
        if (application.model.get("export_diagnostics") or {}).get("status") == "partial"
        else "analyzed"
    )
    application.target_context = provenance
    application.health = {
        "low_code": low_code_health(
            application.platform, application.model, findings, provenance
        )
    }
    application.update_timestamp()
    save_application(application.to_dict())
    save_findings(application.id, findings)
    try:
        ticket_sync.sync_in_background(application.to_dict(), findings)
    except Exception:
        pass


def _model_result(parent, target, payload):
    """Analyse an exported model and persist a child scan with target provenance."""
    if not isinstance(payload, dict) or not isinstance(payload.get("model"), dict):
        raise ValueError("Provide the exported model as a JSON object in the 'model' property.")
    platform = _model_type(target)
    name = _safe_model_name(payload, target)
    result, rules = _analyze_model_document(platform, payload["model"])
    application, findings = _new_model_application(parent, target, platform, result, rules, name)
    provenance = _model_provenance(parent, target, name)
    _persist_model_application(application, findings, provenance)
    return {
        "application_id": application.id,
        "status": "partial" if application.status == "partial" else "completed",
        "model_statistics": platform_model_statistics(platform, application.model),
        "health": application.health,
        "provenance": provenance,
    }


def _discovery_error(payload: dict[str, Any], response_status: int) -> dict[str, Any] | None:
    if response_status < 400 and payload.get("success"):
        return None
    return {
        "status": "failed",
        "error": str(payload.get("error") or "URL scan failed.")[:500],
        "provenance": {},
    }


def _discovery_result(target: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    child = payload.get("application")
    child = child if isinstance(child, dict) else {}
    partial = bool(payload.get("partial")) or str(child.get("status") or "") in {
        "partial", "certificate_rejected"
    }
    return {
        "application_id": str(payload.get("application_id") or child.get("id") or ""),
        "status": "partial" if partial else "completed",
        "error": str(payload.get("error") or ""),
        "provenance": {
            "requested_url": target["source"],
            "final_url": str(child.get("final_url") or ""),
            "platform": str(child.get("platform") or "Generic"),
        },
    }


def _run_url_target(parent, target, compatibility):
    from backend.route_discovery import _discover_application

    try:
        assert_target_allowed(target["source"])
        response = _discover_application(target["source"], compatibility)
    except Exception:
        return {"status": "failed", "error": "The URL target failed validation or discovery."}
    payload = response.get_json(silent=True) or {}
    error = _discovery_error(payload, int(response.status_code))
    if error:
        return {**error, "provenance": {"requested_url": target["source"]}}
    return _discovery_result(target, payload)


def _repository_dispatch_failure(target, error):
    message = error[0].get_json().get("error", "Repository access was refused.")
    return {"status": "failed", "error": str(message)[:500], "provenance": {"repository": target["source"]}}


def _repository_dispatch_response(target, repository, response):
    if response.status_code != 204:
        return {
            "status": "failed",
            "error": f"GitHub refused to start the SecGuard workflow (HTTP {response.status_code}).",
            "provenance": {"repository": target["source"]},
        }
    return {
        "status": "running",
        "actions_url": f"{repository['html_url']}/actions/workflows/{settings.GITHUB_WORKFLOW}",
        "provenance": {
            "repository": repository["name"],
            "default_branch": repository.get("default_branch") or "main",
        },
    }


def _run_repository_target(target):
    user_access, error = _repository_target_access(str(target["source"]))
    if error:
        return _repository_dispatch_failure(target, error)
    user, repository = user_access
    try:
        response = github_auth.dispatch_workflow(user, repository)
    except github_auth.requests.RequestException:
        return {
            "status": "failed",
            "error": "Could not reach GitHub to start the repository workflow.",
            "provenance": {"repository": target["source"]},
        }
    return _repository_dispatch_response(target, repository, response)


def _run_target(parent, target, payload, compatibility):
    kind = target.get("type")
    if not target.get("enabled", True):
        return {"status": "paused", "error": "Target is paused."}
    handlers = {
        "url": lambda: _run_url_target(parent, target, compatibility),
        "repository": lambda: _run_repository_target(target),
        "mendix": lambda: _run_model_target(parent, target, payload),
        "outsystems": lambda: _run_model_target(parent, target, payload),
    }
    handler = handlers.get(kind)
    if handler is None:
        return {"status": "unsupported", "error": "Unsupported target type."}
    return handler()


def _model_target_failure(target, message):
    return {
        "status": "failed",
        "error": message,
        "provenance": {"target_type": target.get("type"), "source": target.get("source")},
    }


def _run_model_target(parent, target, payload):
    try:
        return _model_result(parent, target, payload)
    except (ValueError, TypeError, KeyError, MalformedOutSystemsExportError):
        return _model_target_failure(
            target, "The model export is invalid or incomplete and could not be analysed."
        )
    except Exception:
        return _model_target_failure(
            target, "The model export could not be analysed."
        )


def _store_result(parent, target, result):
    status = result.get("status") or "failed"
    record_target_result(
        target,
        status,
        application_id=str(result.get("application_id") or ""),
        error=str(result.get("error") or ""),
        provenance=result.get("provenance") or {},
        actions_url=str(result.get("actions_url") or ""),
    )
    parent["scan_targets"] = hydrate_targets(parent)
    summary = _save_parent(parent)
    return {
        "target_id": target["id"],
        "type": target["type"],
        "label": target["label"],
        **result,
        "target_status": status,
        "application_status": summary["status"],
    }


def _parent_error(application_id):
    return _not_found("Application not found.")


def _request_object():
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else None


def _valid_app_name(payload):
    name = str(payload.get("name") or "").strip()
    if not _NAME.fullmatch(name):
        return ""
    return name


def _create_hybrid_record(name):
    slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:80] or "application"
    application = Application.create(
        requested_url=f"hybrid://{slug}",
        final_url=f"hybrid://{slug}",
        name=name,
    )
    application.set_platform("Hybrid")
    application.status = "pending"
    application.scan_targets = []
    application.scan_targets_initialized = True
    save_application(application.to_dict())
    save_findings(application.id, [])
    return application


def _validate_new_target(payload):
    try:
        target = create_target(payload.get("type"), payload.get("source"), payload.get("label", ""))
        if target["type"] == "url":
            assert_target_allowed(target["source"])
        if target["type"] == "repository":
            _access, error = _repository_target_access(target["source"])
            if error:
                return None, error
        return target, None
    except ValueError:
        return None, (jsonify({"success": False, "error": "The target is invalid or cannot be reached under the scan policy."}), 400)
    except Exception:
        return None, (jsonify({"success": False, "error": "The target could not be validated."}), 400)


def _append_target(parent, target):
    targets = hydrate_targets(parent)
    if any(item.get("id") == target["id"] for item in targets):
        return None, (jsonify({"success": False, "error": "This target is already attached to the application."}), 409)
    targets.append(target)
    parent["scan_targets"] = targets
    summary = _save_parent(parent)
    return {"target": target, "targets": targets, "summary": summary}, None


def _run_scheduled_url_targets(compatibility):
    results = []
    for summary in list_applications():
        if str(summary.get("platform") or "").lower() != "hybrid":
            continue
        parent = _application(str(summary.get("id") or ""))
        if parent is None:
            continue
        results.extend(_run_parent_scheduled_urls(parent, compatibility))
    return results


def _run_parent_scheduled_urls(parent, compatibility):
    results = []
    for target in list(hydrate_targets(parent)):
        if not _target_is_scheduled_url(target):
            continue
        result = _run_target(parent, target, {}, compatibility)
        results.append(_store_result(parent, target, result))
    return results


def _target_is_scheduled_url(target):
    return (
        target.get("enabled", True)
        and target.get("schedule") == "daily"
        and target.get("type") == "url"
    )


def _register_hybrid_creation(app):
    @app.post("/api/hybrid-applications")
    @rate_limited
    def create_hybrid_application():
        if not _authorized():
            return _unauthorized()
        payload = _request_object()
        if payload is None:
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        name = _valid_app_name(payload)
        if not name:
            return jsonify({"success": False, "error": "Application name must contain 1 to 120 printable characters."}), 400
        application = _create_hybrid_record(name)
        return jsonify({"success": True, "application": application.to_dict()}), 201


def _register_target_collection(app):
    @app.get("/api/applications/<application_id>/targets")
    def list_application_targets(application_id):
        if not _authorized():
            return _unauthorized()
        parent = _application(application_id)
        if parent is None:
            return _parent_error(application_id)
        targets = hydrate_targets(parent)
        summary = _save_parent(parent) if not parent.get("scan_targets") else target_summary(targets)
        return jsonify({"success": True, "targets": targets, "summary": summary})

    @app.post("/api/applications/<application_id>/targets")
    @rate_limited
    def add_application_target(application_id):
        parent, error = _authorized_parent(application_id)
        if error:
            return error
        payload = _request_object()
        if payload is None:
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        target, error = _validate_new_target(payload)
        if error:
            return error
        added, error = _append_target(parent, target)
        if error:
            return error
        return jsonify({"success": True, **added}), 201


def _register_target_item(app):
    @app.patch("/api/applications/<application_id>/targets/<target_id>")
    @rate_limited
    def edit_application_target(application_id, target_id):
        if not _authorized():
            return _unauthorized()
        parent = _application(application_id)
        if parent is None:
            return _parent_error(application_id)
        payload = _request_object()
        if payload is None:
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        target = _target_for(parent, target_id)
        if target is None:
            return _not_found("Scan target not found.")
        try:
            update_target(target, payload)
        except ValueError:
            return jsonify({"success": False, "error": "Target settings are invalid."}), 400
        summary = _save_parent(parent)
        return jsonify({"success": True, "target": target, "summary": summary})

    @app.delete("/api/applications/<application_id>/targets/<target_id>")
    @rate_limited
    def remove_application_target(application_id, target_id):
        parent, error = _authorized_parent(application_id)
        if error:
            return error
        targets = hydrate_targets(parent)
        remaining = [target for target in targets if target.get("id") != target_id]
        if len(remaining) == len(targets):
            return _not_found("Scan target not found.")
        parent["scan_targets"] = remaining
        summary = _save_parent(parent)
        return jsonify({"success": True, "targets": remaining, "summary": summary})


def _register_target_scans(app, compatibility):
    @app.post("/api/applications/<application_id>/targets/<target_id>/scan")
    @rate_limited
    def scan_application_target(application_id, target_id):
        if not _authorized():
            return _unauthorized()
        parent = _application(application_id)
        if parent is None:
            return _parent_error(application_id)
        target = _target_for(parent, target_id)
        if target is None:
            return _not_found("Scan target not found.")
        result = _run_target(parent, target, _request_object() or {}, compatibility)
        stored = _store_result(parent, target, result)
        response = jsonify({
            "success": stored["target_status"] not in {"failed", "unsupported"},
            "result": stored,
            "summary": parent.get("target_summary"),
        })
        response.headers["X-SecGuard-Scan-Outcome"] = _metric_outcome(stored["target_status"])
        if stored.get("application_id"):
            response.headers["X-SecGuard-Scan-ID"] = current_request_id()
        return response

    @app.post("/api/applications/<application_id>/targets/scan")
    @rate_limited
    def scan_all_application_targets(application_id):
        if not _authorized():
            return _unauthorized()
        parent = _application(application_id)
        if parent is None:
            return _parent_error(application_id)
        results = _scan_all_targets(parent, _request_object() or {}, compatibility)
        summary = target_summary(hydrate_targets(parent))
        parent["target_summary"] = summary
        response = jsonify({
            "success": all(item["target_status"] not in {"failed", "unsupported"} for item in results),
            "results": results,
            "summary": summary,
            "note": "Model targets require an exported JSON model in the 'models' map. Repository results arrive asynchronously through the registered GitHub workflow.",
        })
        response.headers["X-SecGuard-Scan-Outcome"] = _metric_outcome(summary.get("status"))
        response.headers["X-SecGuard-Scan-ID"] = current_request_id()
        return response


def _scan_all_targets(parent, payload, compatibility):
    model_payloads = payload.get("models")
    model_payloads = model_payloads if isinstance(model_payloads, dict) else {}
    results = []
    for target in list(hydrate_targets(parent)):
        if not target.get("enabled", True):
            continue
        result = _run_target(parent, target, model_payloads.get(target["id"]), compatibility)
        results.append(_store_result(parent, target, result))
    return results



def _register_correlations(app):
    @app.get("/api/applications/<application_id>/correlations")
    def list_application_correlations(application_id):
        if not _authorized():
            return _unauthorized()
        parent = _application(application_id)
        if parent is None:
            return _parent_error(application_id)
        records = []
        for target in hydrate_targets(parent):
            last_scan = target.get("last_scan")
            last_scan = last_scan if isinstance(last_scan, dict) else {}
            child_id = str(last_scan.get("application_id") or "")
            if not child_id:
                continue
            child = _application(child_id)
            if child is None:
                continue
            findings = load_findings(child_id)
            records.append((target, child_id, findings))
        candidates = correlate_target_findings(records)
        return jsonify({
            "success": True,
            "application_id": application_id,
            "correlation_policy": "Exact advisory ID + ecosystem + package name across distinct scan targets; evidence is never merged or suppressed.",
            "candidate_count": len(candidates),
            "candidates": candidates,
        })


def _register_scheduled_scans(app, compatibility):
    @app.post("/api/scan-targets/scheduled")
    @require_api_token
    @rate_limited
    def run_scheduled_url_targets():
        results = _run_scheduled_url_targets(compatibility)
        response = jsonify({
            "success": all(item["target_status"] not in {"failed", "unsupported"} for item in results),
            "scheduled": len(results),
            "results": results,
        })
        statuses = [item.get("target_status") for item in results]
        outcome = (
            "skipped" if not statuses
            else "completed" if all(status in {"completed", "analyzed"} for status in statuses)
            else "partial" if any(status in {"completed", "analyzed", "partial"} for status in statuses)
            else "failed"
        )
        response.headers["X-SecGuard-Scan-Outcome"] = outcome
        response.headers["X-SecGuard-Scan-ID"] = current_request_id()
        return response


def register_routes(app, compatibility):
    """Register the hybrid app, target management and scheduled scan endpoints."""
    _register_hybrid_creation(app)
    _register_target_collection(app)
    _register_target_item(app)
    _register_target_scans(app, compatibility)
    _register_correlations(app)
    _register_scheduled_scans(app, compatibility)
