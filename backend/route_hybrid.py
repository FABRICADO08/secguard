"""Hybrid application and scan-target API.

Each target creates an independent scan record. The parent application stores
target state and child scan references; findings are not collapsed across
different target types or provenance boundaries.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from flask import jsonify, request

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
from backend.storage.findings import save_findings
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
    if str(application.get("platform") or "").lower() == "hybrid":
        application["status"] = summary["status"]
    application["updated_at"] = _now()
    save_application(application)
    return summary


def _parent_not_found():
    return jsonify({"success": False, "error": "Application not found."}), 404


def _target_not_found():
    return jsonify({"success": False, "error": "Scan target not found."}), 404


def _repository_target_access(source: str):
    """Require a signed-in user with write access to a registered SecGuard workflow."""
    user = github_auth.current_user()
    if user is None:
        return None, (jsonify({
            "success": False,
            "error": "Sign in with GitHub before adding or scanning a repository target.",
        }), 401)
    repository = user.repositories.get(source.lower())
    if repository is None:
        return None, (jsonify({
            "success": False,
            "error": "This repository is not accessible to the signed-in GitHub account.",
        }), 404)
    if not repository.get("can_trigger"):
        return None, (jsonify({
            "success": False,
            "error": "Repository targets require GitHub write access.",
        }), 403)
    if not github_oidc.repository_is_trusted(repository["name"]):
        return None, (jsonify({
            "success": False,
            "error": "Register this repository in SecGuard and install its SecGuard workflow before adding it as a hybrid target.",
        }), 409)
    return (user, repository), None


def _find_target(application: dict[str, Any], target_id: str):
    return next(
        (target for target in hydrate_targets(application) if target.get("id") == target_id),
        None,
    )


def _model_result(
    parent: dict[str, Any],
    target: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    platform = "Mendix" if target["type"] == "mendix" else "OutSystems"
    model = payload.get("model")
    if not isinstance(model, dict):
        raise ValueError("Provide the exported model as a JSON object in the 'model' property.")
    name = str(payload.get("name") or target.get("source") or f"{platform.lower()}-model.json")
    safe_name = name.replace("\\", "/").rsplit("/", 1)[-1]
    safe_name = "".join(char for char in safe_name if char.isprintable() and char not in "<>\"'&")[:128]
    try:
        result = analyze_mendix_model(model) if platform == "Mendix" else analyze_outsystems_model(model)
    except UnsupportedModelVersionError as error:
        raise ValueError("Unsupported OutSystems export version. Supported format versions are 1 and 1.0.") from error
    except EmptyModelError as error:
        raise ValueError(str(error)) from error

    findings = result["findings"]
    application = Application.create(
        requested_url=f"{platform.lower()}-model://{safe_name or target['id']}",
        final_url=f"{platform.lower()}-model://{safe_name or target['id']}",
        name=f"{parent.get('name') or 'Hybrid application'} · {platform}",
    )
    application.set_platform(platform)
    application.model = result["model"]
    application.security = {
        **summarize(findings),
        "findings": findings,
        "recommendations": build_recommendations(findings),
        "rules_evaluated": len(MENDIX_RULES if platform == "Mendix" else OUTSYSTEMS_RULES),
        "rule_errors": [],
    }
    application.status = (
        "partial"
        if (application.model.get("export_diagnostics") or {}).get("status") == "partial"
        else "analyzed"
    )
    provenance = {
        "parent_application_id": parent["id"],
        "target_id": target["id"],
        "target_type": target["type"],
        "source": target["source"],
        "model_name": safe_name,
        "uploaded_at": _now(),
    }
    application.target_context = provenance
    application.health = {
        "low_code": low_code_health(platform, application.model, findings, provenance)
    }
    application.update_timestamp()
    save_application(application.to_dict())
    save_findings(application.id, findings)
    try:
        ticket_sync.sync_in_background(application.to_dict(), findings)
    except Exception:
        pass
    return {
        "application_id": application.id,
        "status": "partial" if application.status == "partial" else "completed",
        "model_statistics": platform_model_statistics(platform, application.model),
        "health": application.health,
        "provenance": provenance,
    }


def _run_url_target(parent, target, compatibility):
    from backend.route_discovery import _discover_application

    assert_target_allowed(target["source"])
    response = _discover_application(target["source"], compatibility)
    payload = response.get_json(silent=True) or {}
    status_code = int(response.status_code)
    if status_code >= 400 or not payload.get("success"):
        return {
            "status": "failed",
            "error": str(payload.get("error") or "URL scan failed.")[:500],
            "provenance": {"url": target["source"]},
        }
    child = payload.get("application") or {}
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


def _run_repository_target(target):
    from backend.security import github_auth as auth

    access, error = _repository_target_access(str(target["source"]))
    if error:
        return {
            "status": "failed",
            "error": str(error[0].get_json().get("error") or "Repository access was refused."),
            "provenance": {"repository": target["source"]},
        }
    user, repository = access
    try:
        response = auth.dispatch_workflow(user, repository)
    except auth.requests.RequestException:
        return {
            "status": "failed",
            "error": "Could not reach GitHub to start the repository workflow.",
            "provenance": {"repository": target["source"]},
        }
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


def _run_target(parent, target, payload, compatibility):
    kind = target.get("type")
    if not target.get("enabled", True):
        return {"status": "paused", "error": "Target is paused."}
    if kind == "url":
        return _run_url_target(parent, target, compatibility)
    if kind == "repository":
        return _run_repository_target(target)
    if kind in {"mendix", "outsystems"}:
        try:
            return _model_result(parent, target, payload or {})
        except (ValueError, TypeError, KeyError, MalformedOutSystemsExportError) as error:
            return {
                "status": "failed",
                "error": str(error)[:500] or "The model export could not be analysed.",
                "provenance": {"target_type": kind, "source": target.get("source")},
            }
    return {"status": "unsupported", "error": "Unsupported target type."}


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


def register_routes(app, compatibility):
    @app.post("/api/hybrid-applications")
    @rate_limited
    def create_hybrid_application():
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        name = str(payload.get("name") or "").strip()
        if not _NAME.fullmatch(name):
            return jsonify({"success": False, "error": "Application name must contain 1 to 120 printable characters."}), 400
        slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:80] or "application"
        application = Application.create(
            requested_url=f"hybrid://{slug}",
            final_url=f"hybrid://{slug}",
            name=name,
        )
        application.set_platform("Hybrid")
        application.status = "pending"
        application.scan_targets = []
        application.target_summary = target_summary([])
        save_application(application.to_dict())
        save_findings(application.id, [])
        return jsonify({"success": True, "application": application.to_dict()}), 201

    @app.get("/api/applications/<application_id>/targets")
    def list_application_targets(application_id):
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        targets = hydrate_targets(parent)
        summary = _save_parent(parent) if not parent.get("scan_targets") else target_summary(targets)
        return jsonify({"success": True, "targets": targets, "summary": summary})

    @app.post("/api/applications/<application_id>/targets")
    @rate_limited
    def add_application_target(application_id):
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        try:
            target = create_target(payload.get("type"), payload.get("source"), payload.get("label", ""))
            if target["type"] == "url":
                assert_target_allowed(target["source"])
            if target["type"] == "repository":
                _access, error = _repository_target_access(target["source"])
                if error:
                    return error
            targets = hydrate_targets(parent)
            if any(item.get("id") == target["id"] for item in targets):
                return jsonify({"success": False, "error": "This target is already attached to the application."}), 409
            targets.append(target)
            parent["scan_targets"] = targets
            summary = _save_parent(parent)
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        except Exception:
            app.logger.exception("Could not validate hybrid application target.")
            return jsonify({"success": False, "error": "The target could not be validated."}), 400
        return jsonify({"success": True, "target": target, "targets": targets, "summary": summary}), 201

    @app.patch("/api/applications/<application_id>/targets/<target_id>")
    @rate_limited
    def edit_application_target(application_id, target_id):
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "The request body must be a JSON object."}), 400
        target = _find_target(parent, target_id)
        if target is None:
            return _target_not_found()
        try:
            update_target(target, payload)
            summary = _save_parent(parent)
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        return jsonify({"success": True, "target": target, "summary": summary})

    @app.delete("/api/applications/<application_id>/targets/<target_id>")
    @rate_limited
    def remove_application_target(application_id, target_id):
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        targets = hydrate_targets(parent)
        remaining = [target for target in targets if target.get("id") != target_id]
        if len(remaining) == len(targets):
            return _target_not_found()
        parent["scan_targets"] = remaining
        summary = _save_parent(parent)
        return jsonify({"success": True, "targets": remaining, "summary": summary})

    @app.post("/api/applications/<application_id>/targets/<target_id>/scan")
    @rate_limited
    def scan_application_target(application_id, target_id):
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        target = _find_target(parent, target_id)
        if target is None:
            return _target_not_found()
        payload = request.get_json(silent=True) or {}
        result = _run_target(parent, target, payload, compatibility)
        stored = _store_result(parent, target, result)
        return jsonify({"success": stored["target_status"] not in {"failed", "unsupported"}, "result": stored, "summary": parent.get("target_summary")})

    @app.post("/api/applications/<application_id>/targets/scan")
    @rate_limited
    def scan_all_application_targets(application_id):
        if not _authorized():
            return jsonify({"success": False, "error": "Sign in or provide a scan-scoped API key."}), 401
        parent = _application(application_id)
        if parent is None:
            return _parent_not_found()
        payload = request.get_json(silent=True) or {}
        model_payloads = payload.get("models") if isinstance(payload, dict) else {}
        model_payloads = model_payloads if isinstance(model_payloads, dict) else {}
        results = []
        for target in list(hydrate_targets(parent)):
            if not target.get("enabled", True):
                continue
            result = _run_target(parent, target, model_payloads.get(target["id"]), compatibility)
            results.append(_store_result(parent, target, result))
        summary = target_summary(hydrate_targets(parent))
        parent["target_summary"] = summary
        return jsonify({
            "success": all(item["target_status"] not in {"failed", "unsupported"} for item in results),
            "results": results,
            "summary": summary,
            "note": "Model targets require an exported JSON model in the 'models' map. Repository results arrive asynchronously through the registered GitHub workflow.",
        })

    @app.post("/api/scan-targets/scheduled")
    @require_api_token
    @rate_limited
    def run_scheduled_url_targets():
        """Central daily schedule for URL targets; repository Actions schedule themselves."""
        results = []
        for parent in list_applications():
            if str(parent.get("platform") or "").lower() != "hybrid":
                continue
            full = _application(str(parent.get("id") or ""))
            if full is None:
                continue
            for target in list(hydrate_targets(full)):
                if (
                    target.get("enabled", True)
                    and target.get("schedule") == "daily"
                    and target.get("type") == "url"
                ):
                    result = _run_target(full, target, {}, compatibility)
                    results.append(_store_result(full, target, result))
        return jsonify({
            "success": all(item["target_status"] not in {"failed", "unsupported"} for item in results),
            "scheduled": len(results),
            "results": results,
        })
