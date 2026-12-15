"""HTTP routes for alerts, the weekly digest and PDF reports."""

from __future__ import annotations

import re

from datetime import datetime, timezone
import time
from typing import Any

from flask import Response, jsonify, request

from backend.config import observability, settings
from backend.notifications import alerts, service as notification_service
from backend.notifications.channels import Message, configured, send
from backend.portfolio.applications import application_name
from backend.portfolio.objectives import evaluate
from backend.portfolio.summary import portfolio_summary
from backend.reports.digest import digest_message, digest_rows
from backend.reports.evidence import PortfolioEvidenceData, build_evidence_package, build_portfolio_evidence_package
from backend.reports.documents import application_report, portfolio_report
from backend.route_objectives import _signed_out, can_edit
from backend.route_audit import actor as audit_actor
from backend.security import github_auth, github_oidc
from backend.security.auth import SCAN, request_is_authorized
from backend.security.rate_limit import rate_limited
from backend.storage import audit as audit_store
from backend.storage import objectives as objective_store
from backend.storage import teams as team_store
from backend.storage.findings import load_findings_many
from backend.storage.scans import application_exists, list_applications, load_application

_SIGN_IN = "Sign in with GitHub to continue."
_ADMIN_ONLY = "Only SecGuard administrators can send alerts and digests."
_NO_CHANNEL = "No alert channel is configured. Set a Slack or Teams webhook or SMTP settings on the server."


def _scan_incomplete(system: dict[str, Any]) -> bool:
    return str(system.get("status") or "").lower() in {
        "partial", "failed", "cancelled", "unsupported", "unknown"
    }


def _pdf(content: bytes, name: str) -> Response:
    filename = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_") or "secguard"
    return Response(
        content,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'},
    )


def _summary_scan(summary: dict) -> dict:
    return {key: summary.get(key) for key in ("severity_counts", "maintainability", "health")}


def _deliver(message: Message):
    if not can_edit():
        return jsonify({"success": False, "error": _ADMIN_ONLY}), 403
    if not any(configured().values()):
        return jsonify({"success": False, "error": _NO_CHANNEL}), 409
    results = send(message)
    success = all(result == "sent" for result in results.values())
    return jsonify({"success": success, "results": results}), 200 if success else 502


def _register_scan_failure_route(app):
    @app.post("/api/notifications/scan-failure")
    @rate_limited
    def notify_scan_failure():
        claims = github_oidc.request_claims()
        if claims is None:
            return jsonify({"success": False, "error": "A trusted SecGuard GitHub Actions identity is required."}), 401
        run_id = str(claims.get("run_id") or "")
        if not run_id.isdigit():
            return jsonify({"success": False, "error": "The GitHub workflow token has no valid run_id claim."}), 400
        repository = str(claims.get("repository") or "")
        attempt = str(claims.get("run_attempt") or "1")
        run_number = str(claims.get("run_number") or run_id)
        run_url = f"{settings.GITHUB_URL}/{repository}/actions/runs/{run_id}"
        message = Message(
            title=f"SecGuard: repository scan failed in {repository}",
            lines=[
                f"Workflow run #{run_number} (attempt {attempt}) failed on the trusted main-branch scan.",
                "Open the GitHub Actions run for the failed step and remediation details.",
            ],
            link=run_url,
        )
        queued = notification_service.enqueue_event(
            "scan_failure",
            message,
            dedupe_key=f"{repository}:{run_id}",
            event_id=f"{repository}:{run_id}:{attempt}",
        )
        return jsonify({"success": True, "queued_deliveries": queued, "run_id": run_id}), 202


def _register_alert_routes(app):
    @app.get("/api/alerts")
    def alert_settings():
        if _signed_out() and not can_edit():
            return jsonify({"success": False, "error": _SIGN_IN}), 401
        return jsonify(
            {
                "success": True,
                "channels": configured(),
                "min_severity": alerts.threshold(),
                "can_edit": can_edit(),
            }
        )

    @app.post("/api/alerts/test")
    @rate_limited
    def test_alert():
        return _deliver(
            Message(
                title="SecGuard test alert",
                lines=["Alerts from this SecGuard server reach this channel."],
            )
        )

    @app.post("/api/reports/digest")
    @rate_limited
    def send_digest():
        if not can_edit():
            return jsonify({"success": False, "error": _ADMIN_ONLY}), 403
        current = datetime.now(timezone.utc)
        queued = notification_service.enqueue_event(
            "weekly_digest",
            digest_message(digest_rows()),
            dedupe_key="manual-digest",
            now=current,
            force=True,
        )
        if not queued:
            return jsonify({"success": False, "error": "No enabled notification channel is configured, or this digest was sent recently."}), 409
        deliveries = notification_service.drain_pending(now=current)
        return jsonify({"success": True, "queued_deliveries": queued, "deliveries": deliveries}), 202


def _register_notification_routes(app):
    @app.get("/api/notifications/preferences")
    def notification_preferences():
        if _signed_out() and not can_edit():
            return jsonify({"success": False, "error": _SIGN_IN}), 401
        return jsonify({
            "success": True,
            "preferences": notification_service.preferences(),
            "channels_configured": configured(),
            "min_severity": alerts.threshold(),
            "can_edit": can_edit(),
        })

    @app.put("/api/notifications/preferences")
    def update_notification_preferences():
        if not can_edit():
            return jsonify({"success": False, "error": _ADMIN_ONLY}), 403
        saved, problem = notification_service.update_preferences(request.get_json(silent=True))
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        return jsonify({"success": True, "preferences": saved})

    @app.get("/api/notifications/deliveries")
    def notification_deliveries():
        if not can_edit():
            return jsonify({"success": False, "error": _ADMIN_ONLY}), 403
        try:
            limit = int(request.args.get("limit", "50"))
        except ValueError:
            return jsonify({"success": False, "error": "limit must be an integer."}), 400
        return jsonify({"success": True, "deliveries": notification_service.delivery_status(limit)})

    @app.post("/api/notifications/test")
    @rate_limited
    def test_notification_channel():
        if not can_edit():
            return jsonify({"success": False, "error": _ADMIN_ONLY}), 403
        payload = request.get_json(silent=True) or {}
        channel = payload.get("channel")
        if channel is not None and channel not in {"slack", "teams", "email"}:
            return jsonify({"success": False, "error": "channel must be slack, teams or email."}), 400
        results = notification_service.send_test(channel)
        if not results:
            return jsonify({"success": False, "error": _NO_CHANNEL, "results": {}}), 409
        success = all(result == "sent" for result in results.values())
        return jsonify({"success": success, "results": results}), 200 if success else 502

    @app.post("/api/notifications/worker")
    @rate_limited
    def process_notification_worker():
        if not request_is_authorized(SCAN):
            return jsonify({"success": False, "error": "A valid SecGuard API token is required."}), 401
        result = notification_service.process_worker()
        success = result.get("errors", 0) == 0
        return jsonify({"success": success, **result}), 200 if success else 502


def _evidence_time_window():
    from_value, to_value = request.args.get("from"), request.args.get("to")
    try:
        from_at = datetime.fromisoformat(from_value.replace("Z", "+00:00")).timestamp() if from_value else None
        to_at = datetime.fromisoformat(to_value.replace("Z", "+00:00")).timestamp() if to_value else None
    except ValueError:
        return None, (jsonify({"success": False, "error": "from and to must be ISO-8601 timestamps."}), 400)
    if from_at is not None and to_at is not None and from_at > to_at:
        return None, (jsonify({"success": False, "error": "from must be earlier than to."}), 400)
    return (from_value, to_value, from_at, to_at), None


def _evidence_response(application_id, application, window):
    from_value, to_value, from_at, to_at = window
    audit_store.record({
        "at": time.time(),
        "actor": audit_actor(),
        "action": "report.evidence.export",
        "target": f"application:{application_id}",
        "method": "GET",
        "path": request.path,
        "status": 200,
        "outcome": "success",
        "request_id": observability.current_request_id(),
        "metadata": {"from": from_value or "", "to": to_value or ""},
    })
    events, _ = audit_store.search(
        {"target": application_id, "from_at": from_at, "to_at": to_at},
        limit=1000,
    )
    findings = load_findings_many([application_id]).get(application_id, [])
    content = build_evidence_package(application, findings, events, objective_store.load())
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(application.get("name") or application_id)).strip("_") or "secguard"
    return Response(
        content,
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{name}-evidence.zip"'},
    )


def _portfolio_evidence_auth_error():
    if github_auth.enabled() and github_auth.current_user() is None:
        return jsonify({"success": False, "error": _SIGN_IN}), 401
    return None


def _portfolio_evidence_visible_systems():
    visible = github_auth.visible(list_applications())
    requested_id = request.args.get("application_id", "").strip()
    if requested_id:
        visible = [item for item in visible if str(item.get("id") or "") == requested_id]
        if not visible:
            return None, (jsonify({"success": False, "error": "Application not found."}), 404)
    if len(visible) > 250:
        message = "Portfolio evidence export is limited to 250 systems per request. Select one application or narrow the portfolio."
        return None, (jsonify({"success": False, "error": message}), 413)
    return visible, None


def _load_portfolio_evidence_applications(visible):
    return [
        load_application(str(item["id"]))
        for item in visible
        if item.get("id") and application_exists(str(item["id"]))
    ]


def _portfolio_evidence_context():
    auth_error = _portfolio_evidence_auth_error()
    if auth_error is not None:
        return None, auth_error
    return _portfolio_evidence_context_for_window()


def _portfolio_evidence_context_for_window():
    window, error = _evidence_time_window()
    if error is not None:
        return None, error
    visible, error = _portfolio_evidence_visible_systems()
    if error is not None:
        return None, error
    return _portfolio_evidence_context_for_visible(window, visible)


def _portfolio_evidence_context_for_visible(window, visible):
    applications = _load_portfolio_evidence_applications(visible)
    from_value, to_value, from_at, to_at = window
    return (applications, from_value, to_value, from_at, to_at), None


def _portfolio_evidence_content(context):
    applications, from_value, to_value, from_at, to_at = context
    application_ids = [str(item.get("id") or "") for item in applications]
    audit_store.record({
        "at": time.time(),
        "actor": audit_actor(),
        "action": "report.portfolio_evidence.export",
        "target": "portfolio",
        "method": "GET",
        "path": request.path,
        "status": 200,
        "outcome": "success",
        "request_id": observability.current_request_id(),
        "metadata": {"from": from_value or "", "to": to_value or "", "system_count": len(application_ids)},
    })
    findings = load_findings_many(application_ids)
    audit_by_application = {}
    for application_id in application_ids:
        events, _ = audit_store.search(
            {"target": application_id, "from_at": from_at, "to_at": to_at},
            limit=1000,
        )
        audit_by_application[application_id] = events
    portfolio_events, _ = audit_store.search(
        {"target": "portfolio", "from_at": from_at, "to_at": to_at},
        limit=1000,
    )
    data = PortfolioEvidenceData(
        applications=applications,
        findings_by_application=findings,
        audit_events_by_application=audit_by_application,
        portfolio_audit_events=portfolio_events,
        objectives=objective_store.load(),
        time_window={"from": from_value or "", "to": to_value or ""},
    )
    return build_portfolio_evidence_package(data)


def _register_portfolio_evidence_route(app):
    @app.get("/api/reports/portfolio-evidence.zip")
    @rate_limited
    def portfolio_evidence():
        context, error = _portfolio_evidence_context()
        if error:
            return error
        content = _portfolio_evidence_content(context)
        return Response(
            content,
            mimetype="application/zip",
            headers={"Content-Disposition": 'attachment; filename="secguard-portfolio-evidence.zip"'},
        )


def _register_evidence_routes(app):
    _register_portfolio_evidence_route(app)
    @app.get("/api/applications/<application_id>/evidence.zip")
    def application_evidence(application_id: str):
        if not application_exists(application_id):
            return jsonify({"success": False, "error": "Application not found."}), 404
        application = load_application(application_id)
        if github_auth.enabled() and not github_auth.can_view(application):
            return jsonify({"success": False, "error": "Application not found."}), 404
        window, error = _evidence_time_window()
        if error:
            return error
        return _evidence_response(application_id, application, window)



def _register_pdf_routes(app):
    @app.get("/api/applications/<application_id>/report.pdf")
    def application_pdf(application_id: str):
        if not application_exists(application_id):
            return jsonify({"success": False, "error": "Application not found."}), 404
        application = load_application(application_id)
        repository = github_auth.repository_name(application)
        name = application_name(repository, application) if repository else str(application.get("name") or application_id)
        return _pdf(application_report(name, application, objective_store.load()), f"{name}-secguard-report")

    @app.get("/api/reports/portfolio.pdf")
    def portfolio_pdf():
        if github_auth.enabled() and github_auth.current_user() is None:
            return jsonify({"success": False, "error": _SIGN_IN}), 401
        options, error = _portfolio_pdf_options()
        if error:
            return error
        filter_key, search, months = options
        visible = github_auth.visible(list_applications())
        findings_by_scan = load_findings_many(
            [str(application.get("id") or "") for application in visible]
        )
        summary = portfolio_summary(
            visible,
            lambda identifier: findings_by_scan.get(identifier, []),
            months=months,
        )
        team_id = request.args.get("team")
        unit = request.args.get("unit")
        group, title = _report_group(
            team_id, unit, request.args.get("unassigned", "").lower() == "true",
        )
        if group is None:
            return jsonify({"success": False, "error": "Team or business unit not found."}), 404

        scope = _portfolio_pdf_scope(group, filter_key, search, team_id, unit)
        rows, selected_ids = _portfolio_pdf_rows(summary["systems"], scope)
        selected_applications = [
            application for application in visible
            if str(application.get("id") or "") in selected_ids
        ]
        filtered_summary = portfolio_summary(
            selected_applications,
            lambda identifier: findings_by_scan.get(identifier, []),
            months=months,
        )
        context = _portfolio_pdf_context(filtered_summary, rows, months, filter_key, search)
        material_risks = _portfolio_pdf_material_risks(rows, findings_by_scan)
        return _pdf(
            portfolio_report(
                rows, title, context=context, trend=filtered_summary["trend"],
                material_risks=material_risks,
            ),
            "secguard-portfolio-report",
        )


def _portfolio_pdf_options():
    filter_key = str(request.args.get("filter") or "all").lower()
    if filter_key not in {"all", "attention", "clean"}:
        return None, (jsonify({"success": False, "error": "filter must be all, attention or clean."}), 400)
    search = str(request.args.get("search") or "").strip()
    if len(search) > 200:
        return None, (jsonify({"success": False, "error": "search must be 200 characters or fewer."}), 400)
    try:
        months = int(request.args.get("months", "12"))
    except ValueError:
        return None, (jsonify({"success": False, "error": "months must be 3, 6 or 12."}), 400)
    if months not in {3, 6, 12}:
        return None, (jsonify({"success": False, "error": "months must be 3, 6 or 12."}), 400)
    return (filter_key, search, months), None


def _portfolio_pdf_included(system: dict[str, Any], filter_key: str, needle: str) -> bool:
    incomplete = _scan_incomplete(system)
    acute = system["severity_counts"]["critical"] + system["severity_counts"]["high"]
    if filter_key == "attention" and not incomplete and acute == 0:
        return False
    if filter_key == "clean" and (incomplete or acute > 0):
        return False
    return (
        not needle
        or needle in str(system["name"]).lower()
        or needle in str(system.get("url") or "").lower()
    )


def _portfolio_pdf_scan(system: dict[str, Any], repository: dict[str, Any]) -> dict[str, Any]:
    return {
        "severity_counts": system["severity_counts"],
        "maintainability": system.get("maintainability"),
        "health": system.get("health") or {},
        "license_policy": repository.get("license_policy") or {},
        "risk_score": system["risk_score"],
        "status": system["status"],
        "scan_date": system["scan_date"],
        "activity": system["activity"],
        "component_exposure": system["component_exposure"],
    }


def _assigned_repositories(teams: list[dict[str, Any]] | None = None) -> set[str]:
    return {
        str(key).lower()
        for team in (teams if teams is not None else team_store.load())
        for key in team.get("applications", [])
    }


def _in_report_group(repository_name: str, group: set[str], teams: list[dict[str, Any]]) -> bool:
    if group == {"__unassigned__"}:
        return repository_name not in _assigned_repositories(teams)
    return group == {"*"} or repository_name in group


def _team_owns_repository(team, repository_name, team_id, unit):
    matches_team = not team_id or team.get("id") == team_id
    matches_unit = not unit or team.get("business_unit") == unit
    applications = {str(key).lower() for key in team.get("applications", [])}
    return matches_team and matches_unit and repository_name in applications


def _portfolio_ownership(repository_name, teams, team_id=None, unit=None):
    ownership = [
        {
            "team": str(team.get("name") or "Unnamed team"),
            "business_unit": str(team.get("business_unit") or ""),
            "owner": str(team.get("owner") or ""),
        }
        for team in teams
        if _team_owns_repository(team, repository_name, team_id, unit)
    ]
    return sorted(ownership, key=lambda item: (item["business_unit"].casefold(), item["team"].casefold()))


def _portfolio_pdf_scope(group, filter_key, search, team_id=None, unit=None):
    return {
        "group": group,
        "filter_key": filter_key,
        "needle": search.lower(),
        "objectives": objective_store.load(),
        "teams": team_store.load(),
        "team_id": team_id,
        "unit": unit,
    }


def _portfolio_pdf_row(system, scope):
    application = load_application(str(system["id"])) or {}
    repository = application.get("repository") or {}
    repository_name = github_auth.repository_name(application).lower()
    if not _in_report_group(repository_name, scope["group"], scope["teams"]):
        return None, set()
    if not _portfolio_pdf_included(system, scope["filter_key"], scope["needle"]):
        return None, set()
    scan = _portfolio_pdf_scan(system, repository)
    selected_ids = {
        str(item.get("id") or "")
        for item in system.get("history", [])
        if item.get("id")
    }
    return {
        "name": application_name(repository_name, application) if repository_name else str(system["name"]),
        "application_id": str(system.get("id") or ""),
        "ownership": _portfolio_ownership(
            repository_name, scope["teams"], scope["team_id"], scope["unit"]
        ),
        "scan": scan,
        "objectives": evaluate(scope["objectives"], scan),
    }, selected_ids


def _portfolio_pdf_rows(systems, scope):
    rows = []
    selected_ids = set()
    for system in systems:
        row, identifiers = _portfolio_pdf_row(system, scope)
        if row is None:
            continue
        rows.append(row)
        selected_ids.update(identifiers)
    rows.sort(key=lambda row: (
        -int(row["scan"].get("risk_score") or 0),
        -int((row["scan"]["severity_counts"] or {}).get("critical", 0)),
        -int((row["scan"]["severity_counts"] or {}).get("high", 0)),
        row["name"].lower(),
    ))
    return rows, selected_ids


def _portfolio_pdf_material_risks(rows, findings_by_scan):
    risks = []
    severity_order = {"critical": 0, "high": 1}
    for row in rows:
        for finding in findings_by_scan.get(row.get("application_id"), []):
            severity = str(finding.get("severity") or "").lower()
            if severity not in severity_order:
                continue
            risks.append({
                "system": row["name"],
                "severity": severity,
                "title": alerts._safe_finding_title(finding.get("title")),
                "rule_id": str(finding.get("rule_id") or "SECURITY-FINDING")[:80],
            })
    risks.sort(key=lambda item: (
        severity_order[item["severity"]],
        item["system"].casefold(),
        item["rule_id"],
    ))
    return risks[:100]


def _portfolio_pdf_context(filtered_summary, rows, months, filter_key, search):
    freshness = max(
        (str(row["scan"].get("scan_date") or "") for row in rows),
        default="No scan data",
    )
    return {
        "generated_at": filtered_summary["generated_at"],
        "period_months": months,
        "filter": filter_key,
        "search": search,
        "freshness": freshness,
        "metric_definitions": (
            "Risk score is 0–100 with higher values indicating greater risk. "
            "Ranking is worst-first by risk score, then critical and high findings, then system name. "
            "Incomplete scans are not treated as clean or as remediation."
        ),
    }


def _named_report_group(team_id: str | None, unit: str | None) -> tuple[set[str] | None, str]:
    if not team_id and not unit:
        return {"*"}, "Portfolio report"
    field, value = ("id", team_id) if team_id else ("business_unit", unit)
    teams = [team for team in team_store.load() if team.get(field) == value]
    if not teams:
        return None, ""
    label = teams[0]["name"] if team_id else unit
    return {key for team in teams for key in team["applications"]}, f"{label} portfolio report"


def _report_group(team_id: str | None, unit: str | None, unassigned: bool = False) -> tuple[set[str] | None, str]:
    """Application keys of the requested team or business unit and report title."""
    if unassigned and not team_id and not unit:
        return {"__unassigned__"}, "Unassigned portfolio report"
    return _named_report_group(team_id, unit)


def register_report_routes(app):
    _register_scan_failure_route(app)
    _register_notification_routes(app)
    _register_alert_routes(app)
    _register_pdf_routes(app)
    _register_evidence_routes(app)
