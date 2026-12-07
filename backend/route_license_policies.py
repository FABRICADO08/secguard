"""Portfolio and system licence-policy management."""

from __future__ import annotations

from datetime import datetime, timezone

from flask import jsonify, request

from backend.recommendations import build_recommendations
from backend.repository.license_policy import (
    DEFAULT_POLICY,
    evaluate_dependencies,
    policy_digest,
    summarize_policy_results,
    validate_policy,
)
from backend.risk.scoring import summarize
from backend.security import github_auth
from backend.security.auth import request_is_authorized
from backend.storage import portfolio_settings, scans
from backend.storage.findings import save_findings


POLICY_KEY = "license_policy"


def _can_edit() -> bool:
    if request_is_authorized():
        return True
    return github_auth.current_user() is not None if github_auth.enabled() else False


def _actor() -> str:
    if request_is_authorized():
        return "api-key"
    user = github_auth.current_user() if github_auth.enabled() else None
    return str(getattr(user, "login", "") or "unknown")


def _stored_policy() -> dict:
    stored = portfolio_settings.load(POLICY_KEY)
    policy, _ = validate_policy(stored) if stored else (dict(DEFAULT_POLICY), "")
    return policy if policy is not None else dict(DEFAULT_POLICY)


def _repository_policy_config(repository: dict) -> dict:
    local_policy = repository.get("license_policy_config")
    if not local_policy:
        return dict(DEFAULT_POLICY)
    validated, _ = validate_policy(local_policy)
    if validated is not None:
        return validated
    return {**DEFAULT_POLICY, "default": "review"}


def _application_policy_context(application: dict, repository_info: dict) -> dict[str, str]:
    return {
        "portfolio": "portfolio",
        "system_id": str(application.get("id") or ""),
        "system_name": str(application.get("name") or ""),
        "repository": str(repository_info.get("name") or application.get("name") or ""),
    }


def _update_application_findings(application: dict, policy_findings: list[dict]) -> None:
    security = application.get("security")
    security = security if isinstance(security, dict) else {}
    existing = security.get("findings")
    existing = existing if isinstance(existing, list) else []
    findings = [
        item for item in existing
        if item.get("rule_id") not in {"REPO-LIC-007", "REPO-LIC-008"}
    ]
    findings.extend(policy_findings)
    application["security"] = {
        **summarize(findings),
        "findings": findings,
        "recommendations": build_recommendations(findings),
        "rules_evaluated": security.get("rules_evaluated", 0),
        "rule_errors": security.get("rule_errors", []),
    }


def _reevaluate_application(application: dict, portfolio_policy: dict, observed_at: str) -> bool:
    repository = application.get("repository")
    if not isinstance(repository, dict):
        return False
    dependencies = repository.get("dependencies")
    if not isinstance(dependencies, list):
        return False
    repository_info = repository.get("repository")
    repository_info = repository_info if isinstance(repository_info, dict) else {}
    local_policy = _repository_policy_config(repository)
    context = _application_policy_context(application, repository_info)
    evaluated, policy_findings = evaluate_dependencies(
        dependencies,
        [local_policy, portfolio_policy],
        context,
        datetime.fromisoformat(observed_at),
    )
    repository["dependencies"] = evaluated
    combined_hash = policy_digest({"repository": local_policy, "portfolio": portfolio_policy})
    summary = summarize_policy_results(evaluated, combined_hash, observed_at)
    repository["license_policy"] = {
        **summary,
        "scopes": ["portfolio", "system", "repository", "package"],
    }
    license_summary = repository.get("licenses")
    if isinstance(license_summary, dict):
        license_summary["policy"] = repository["license_policy"]
    _update_application_findings(application, policy_findings)
    return True


def _reevaluate_portfolio(policy: dict) -> int:
    observed_at = datetime.now(timezone.utc).isoformat()
    count = 0
    for summary in scans.list_applications():
        application_id = str(summary.get("id") or "")
        if not application_id:
            continue
        application = scans.load_application(application_id)
        if not isinstance(application, dict) or application.get("platform") != "Repository":
            continue
        if _reevaluate_application(application, policy, observed_at):
            scans.save_application(application)
            save_findings(application_id, application.get("security", {}).get("findings", []))
            count += 1
    return count


def register_routes(app):
    @app.get("/api/portfolio/license-policy")
    def get_license_policy():
        if not _can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to view licence policies."}), 401
        stored = portfolio_settings.load(POLICY_KEY)
        return jsonify({
            "success": True,
            "policy": _stored_policy(),
            "history": stored.get("history", []) if isinstance(stored, dict) else [],
            "can_edit": _can_edit(),
        })

    @app.put("/api/portfolio/license-policy")
    def put_license_policy():
        if not _can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to change licence policies."}), 401
        policy, problem = validate_policy(request.get_json(silent=True))
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        previous = portfolio_settings.load(POLICY_KEY)
        history = previous.get("history", []) if isinstance(previous, dict) else []
        if not isinstance(history, list):
            history = []
        now = datetime.now(timezone.utc).isoformat()
        previous_policy = _stored_policy()
        history.append({
            "changed_at": now,
            "actor": _actor(),
            "previous_hash": policy_digest(previous_policy),
            "new_hash": policy_digest(policy),
            "rules": len(policy["rules"]),
            "exceptions": len(policy["exceptions"]),
        })
        stored = {**policy, "history": history[-100:]}
        portfolio_settings.save(POLICY_KEY, stored)
        affected = _reevaluate_portfolio(policy)
        return jsonify({
            "success": True,
            "policy": policy,
            "history": stored["history"],
            "reevaluated_systems": affected,
        })


def apply_current_policy(application: dict) -> dict:
    """Apply the current portfolio/system policy to a freshly ingested scan."""
    _reevaluate_application(
        application,
        _stored_policy(),
        datetime.now(timezone.utc).isoformat(),
    )
    return application
