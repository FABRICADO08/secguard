"""HTTP routes for application records, findings, and rule catalogues."""

from datetime import datetime, timezone

from flask import current_app, g, jsonify, request

from backend.model.normalized import platform_model_statistics
from backend.platforms.mendix.findings import RULE_CATALOGUE as MENDIX_RULE_CATALOGUE
from backend.platforms.outsystems.findings import (
    RULE_CATALOGUE as OUTSYSTEMS_RULE_CATALOGUE,
)
from backend.portfolio import triage
from backend.portfolio.open_source import open_source_overview
from backend.portfolio.summary import finding_key, portfolio_summary
from backend.repository.findings import (
    CODE_SECURITY_RECOMMENDATIONS,
    CODE_SECURITY_SEVERITY,
    QUALITY_RECOMMENDATIONS,
    QUALITY_SEVERITY,
    RULE_CATALOGUE as REPOSITORY_RULE_CATALOGUE,
)
from backend.risk.scoring import summarize
from backend.rules.engine import default_rules
from backend.security import github_auth
from backend.security.auth import request_is_authorized, require_api_token
from backend.storage import deletion, retention
from backend.storage import triage as triage_store
from backend.storage.findings import load_findings
from backend.storage.scans import (
    application_exists,
    delete_application,
    list_applications,
    load_application,
)
from backend.tickets import sync as ticket_sync\nfrom backend.route_audit import actor as audit_actor


def _platform_rules(platform: str, catalogue: dict) -> list[dict]:
    """Convert platform catalogue metadata into complete API response records."""
    return [
        {
            "id": rule_id,
            "title": metadata["title"],
            "severity": metadata.get("severity", "varies"),
            "category": metadata["category"],
            "confidence": metadata.get("confidence", "varies"),
            "platform": platform,
            "cwe": metadata.get("cwe", ""),
            "owasp": metadata.get("owasp", ""),
            "description": metadata.get("description") or metadata["title"],
            "recommendation": metadata.get("recommendation") or
                "Review the finding evidence and apply the least-privilege remediation for the affected component.",
            "evidence": metadata.get("evidence") or
                "Rule-specific observed evidence is attached to each emitted finding.",
        }
        for rule_id, metadata in catalogue.items()
    ]


def _repository_rules() -> list[dict]:
    """Build the repository rule catalogue from the same metadata used by findings."""
    records = []
    for rule_id, metadata in REPOSITORY_RULE_CATALOGUE.items():
        recommendation = (
            CODE_SECURITY_RECOMMENDATIONS.get(rule_id)
            or QUALITY_RECOMMENDATIONS.get(rule_id)
            or (
                "Review the advisory, confirm the affected package and upgrade to the smallest "
                "compatible fixed release."
                if metadata["category"] == "supply-chain"
                else "Review the organisation's licence policy and document the compatibility decision."
                if metadata["category"] == "licensing"
                else "Review the finding evidence and apply the least-privilege remediation."
            )
        )
        severity = CODE_SECURITY_SEVERITY.get(
            rule_id, QUALITY_SEVERITY.get(rule_id, "varies")
        )
        records.append({
            **metadata,
            "severity": severity,
            "confidence": "varies",
            "description": (
                f"{metadata['title']}. SecGuard evaluates repository source, dependency "
                "metadata, manifests or infrastructure configuration as applicable."
            ),
            "recommendation": recommendation,
            "evidence": (
                "The finding carries rule-specific file, line, package, version, advisory "
                "or configuration evidence."
            ),
            "platform": "Repository",
            "id": rule_id,
        })
    return records


def _register_application_list_routes(app):
    @app.get("/api/applications")
    def applications():
        """List application summaries visible to the current user."""
        return jsonify(
            {
                "success": True,
                "applications": github_auth.visible(list_applications()),
            }
        )

    @app.get("/api/portfolio/summary")
    def portfolio():
        """Return summary metrics for all visible applications."""
        return jsonify(
            {
                "success": True,
                **portfolio_summary(
                    github_auth.visible(list_applications()), load_findings
                ),
            }
        )


def _register_open_source_route(app):
    @app.get("/api/portfolio/open-source")
    def portfolio_open_source():
        """Return the third-party library inventory of every visible system."""
        return jsonify(
            {
                "success": True,
                **open_source_overview(
                    github_auth.visible(list_applications()), load_application
                ),
            }
        )


def _register_application_detail_routes(app):
    @app.get("/api/applications/<application_id>")
    def get_application(application_id: str):
        """Return one stored application and its model statistics."""
        if not application_exists(application_id):
            return jsonify(
                {"success": False, "error": "Application not found."}
            ), 404
        try:
            application = load_application(application_id)
            return jsonify(
                {
                    "success": True,
                    "application": application,
                    "model_statistics": platform_model_statistics(
                        application.get("platform", ""), application.get("model", {})
                    ),
                }
            )
        except Exception:
            current_app.logger.exception("Could not load application.")
            return jsonify(
                {"success": False, "error": "Could not load application."}
            ), 500


def _register_finding_routes(app):
    @app.delete("/api/applications/<application_id>")
    @require_api_token
    def remove_application(application_id: str):
        """Create an auditable deletion request and report partial external cleanup."""
        payload = request.get_json(silent=True) or {}
        try:
            result = deletion.request_delete(
                application_id,
                str(payload.get("reason") or ""),
                audit_actor(),
                request_id=payload.get("request_id"),
                retry=payload.get("retry") is True,
                dry_run=payload.get("dry_run") is True,
            )
        except deletion.DeletionLedgerUnavailable:
            return jsonify({"success": False, "error": "The external deletion ledger is unavailable; no deletion was attempted."}), 503
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        status = {"completed": 200, "partial": 207, "held": 423, "preview": 200}.get(result.get("status"), 202)
        return jsonify({"success": result.get("status") == "completed", **result}), status

    @app.post("/api/retention/prune")
    @require_api_token
    def prune_scans():
        """Delete scans past the retention window; ``?dry_run=1`` only lists them."""
        return jsonify({"success": True, **retention.prune(dry_run=request.args.get("dry_run") == "1")})

    @app.get("/api/applications/<application_id>/findings")
    def application_findings(application_id: str):
        """List an application's findings with optional filters."""
        if not application_exists(application_id):
            return jsonify(
                {"success": False, "error": "Application not found."}
            ), 404
        findings = _with_workflow(application_id)
        filters = {
            key: str(request.args.get(key)).lower()
            for key in ("severity", "category", "platform", "rule_id", "status")
            if request.args.get(key)
        }
        for key, value in filters.items():
            findings = [
                finding
                for finding in findings
                if _field(finding, key).lower() == value
            ]
        return jsonify(
            {
                "success": True,
                "application_id": application_id,
                "filters": filters,
                "summary": summarize(findings),
                "findings": findings,
            }
        )

    @app.get("/api/applications/<application_id>/findings/<finding_id>")
    def application_finding(application_id: str, finding_id: str):
        """Return a finding from the requested application."""
        if not application_exists(application_id):
            return jsonify(
                {"success": False, "error": "Application not found."}
            ), 404
        finding = _find(application_id, finding_id)
        if finding is None:
            return jsonify({"success": False, "error": "Finding not found."}), 404
        return jsonify(
            {"success": True, "finding": finding, "can_edit": _can_triage(application_id)}
        )


def _register_workflow_route(app):
    @app.put("/api/applications/<application_id>/findings/<finding_id>/workflow")
    def update_finding_workflow(application_id: str, finding_id: str):
        """Record a status, owner, due date or reason change on a finding."""
        if not application_exists(application_id):
            return jsonify({"success": False, "error": "Application not found."}), 404
        if not _can_triage(application_id):
            return jsonify(
                {"success": False, "error": "You need write access to this application."}
            ), 403
        finding = _find(application_id, finding_id)
        if finding is None:
            return jsonify({"success": False, "error": "Finding not found."}), 404
        system = triage.system_key(load_application(application_id))
        payload = request.get_json(silent=True)
        actor = _actor()

        audit_delta = {}

        def change(previous: dict) -> tuple[dict | None, str]:
            update, problem = triage.clean_update(payload, previous)
            if problem:
                return None, problem
            updated = triage.apply_update(previous, update, actor)
            audit_delta.update({
                "before": {
                    "status": previous.get("status", ""),
                    "owner": previous.get("owner", ""),
                    "due_date": previous.get("due_date", ""),
                },
                "after": {
                    "status": updated.get("status", ""),
                    "owner": updated.get("owner", ""),
                    "due_date": updated.get("due_date", ""),
                },
            })
            return updated, ""

        record, problem = triage_store.update_record(system, finding_key(finding), change)
        if record is None:
            return jsonify({"success": False, "error": problem}), 400
        g.audit_metadata = audit_delta
        ticket_error = ticket_sync.push(system, finding_key(finding), record, actor)
        record = triage_store.load_system(system).get(finding_key(finding), record)
        today = datetime.now(timezone.utc).date()
        return jsonify(
            {
                "success": True,
                "workflow": triage.workflow(finding, record, today),
                "ticket_error": ticket_error,
            }
        )


def _with_workflow(application_id: str) -> list[dict]:
    system = triage.system_key(load_application(application_id))
    return triage.annotate(load_findings(application_id), triage_store.load_system(system))


def _find(application_id: str, finding_id: str) -> dict | None:
    return next(
        (item for item in _with_workflow(application_id) if item.get("id") == finding_id),
        None,
    )


def _field(finding: dict, key: str) -> str:
    if key == "status":
        return str(finding["workflow"]["status"])
    return str(finding.get(key, ""))


def _actor() -> str:
    user = github_auth.current_user() if github_auth.enabled() else None
    return user.login if user else "administrator"


def _can_triage(application_id: str) -> bool:
    """Deployment administrators, or GitHub users who can push to the repository."""
    application = load_application(application_id)
    user = github_auth.current_user() if github_auth.enabled() else None
    if user is not None and application.get("platform") == "Repository":
        name = github_auth.repository_name(application).lower()
        if (user.repositories.get(name) or {}).get("can_trigger"):
            return True
    return request_is_authorized()


def _register_rules_route(app):
    @app.get("/api/rules")
    def rules_catalogue():
        """Return generic and platform-specific rule definitions."""
        rules = [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity,
                "category": rule.category,
                "confidence": rule.confidence,
                "platform": rule.platform,
                "cwe": rule.cwe,
                "owasp": rule.owasp,
                "description": rule.description or rule.title,
                "recommendation": rule.recommendation or
                    "Review the finding evidence and apply the recommended remediation.",
                "evidence": "Observed evidence is attached to each emitted finding.",
            }
            for rule in default_rules()
        ]
        rules.extend(_platform_rules("Mendix", MENDIX_RULE_CATALOGUE))
        rules.extend(_platform_rules("OutSystems", OUTSYSTEMS_RULE_CATALOGUE))
        rules.extend(_repository_rules())
        return jsonify({"success": True, "rules": rules})




def _register_privacy_routes(app):
    @app.get("/api/applications/<application_id>/deletion-preview")
    @require_api_token
    def preview_application_deletion(application_id: str):
        return jsonify({"success": True, **deletion.preview(application_id)})

    @app.get("/api/deletion-requests/<request_id>")
    @require_api_token
    def deletion_request_status(request_id: str):
        result = deletion.request_status(request_id)
        if result is None:
            return jsonify({"success": False, "error": "Deletion request not found."}), 404
        return jsonify({"success": True, **result})

    @app.post("/api/applications/<application_id>/legal-holds")
    @require_api_token
    def create_application_legal_hold(application_id: str):
        payload = request.get_json(silent=True) or {}
        try:
            expires = payload.get("expires_at")
            expires_at = datetime.fromisoformat(str(expires).replace("Z", "+00:00")).timestamp() if expires else None
            result = deletion.create_legal_hold(
                application_id, str(payload.get("reason") or ""), audit_actor(),
                str(payload.get("scope") or "all"), expires_at,
            )
        except deletion.DeletionLedgerUnavailable:
            return jsonify({"success": False, "error": "The external deletion ledger is unavailable."}), 503
        except FileNotFoundError as error:
            return jsonify({"success": False, "error": str(error)}), 404
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        return jsonify({"success": True, **result}), 201

    @app.delete("/api/applications/<application_id>/legal-holds/<hold_id>")
    @require_api_token
    def release_application_legal_hold(application_id: str, hold_id: str):
        payload = request.get_json(silent=True) or {}
        try:
            result = deletion.release_legal_hold(
                application_id, hold_id, str(payload.get("reason") or ""), audit_actor()
            )
        except deletion.DeletionLedgerUnavailable:
            return jsonify({"success": False, "error": "The external deletion ledger is unavailable."}), 503
        except FileNotFoundError as error:
            return jsonify({"success": False, "error": str(error)}), 404
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        return jsonify({"success": True, **result})


def register_routes(app):
    _register_application_list_routes(app)
    _register_open_source_route(app)
    _register_application_detail_routes(app)
    _register_finding_routes(app)\n    _register_privacy_routes(app)
    _register_workflow_route(app)
    _register_rules_route(app)
