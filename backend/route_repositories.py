"""HTTP routes for repository scans, health, and GitHub workflow actions."""

import logging
import re

from flask import jsonify, request

from backend.config import settings
from backend.notifications import alerts, service as notification_service
from backend.portfolio.applications import application_name as _application_name
from backend.portfolio.scan_targets import link_repository_scan
from backend.portfolio.applications import (
    latest_repository_scans as _latest_repository_scans,
)
from backend.portfolio.objectives import evaluate
from backend.portfolio.teams import teams_for
from backend.repository.ingest import application_from_report, report_fingerprint
from backend.repository.health import portfolio_health
from backend.route_license_policies import apply_current_policy
from backend.request_validation import json_object_body
from backend.repository.sbom import cyclonedx, spdx
from backend.security import github_auth, github_workflow
from backend.security.auth import SCAN, request_is_authorized, require_scope
from backend.security.rate_limit import rate_limited
from backend.storage import application_names
from backend.storage import objectives as objective_store
from backend.storage import sessions as session_store
from backend.storage import teams as team_store
from backend.storage.repository_upload_lock import ReportUploadLockUnavailable, report_upload_lock
from backend.storage.findings import save_findings
from backend.storage.scans import (
    application_exists,
    list_applications,
    load_application,
    save_application,
)
from backend.tickets import sync as ticket_sync



log = logging.getLogger(__name__)


def _repository_report(application_id: str) -> dict | None:
    """Load a repository report and its stored findings, if available."""
    if not application_exists(application_id):
        return None
    application = load_application(application_id)
    report = application.get("repository") or {}
    if not report:
        return None
    return {
        **report,
        "findings": application.get("security", {}).get("findings", []),
    }


def _scan_summary(application: dict | None) -> dict | None:
    """Select the fields used for a repository's latest-scan summary."""
    if not application:
        return None
    repository = application.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    security = application.get("security")
    security = security if isinstance(security, dict) else {}
    # list_applications() returns compact summaries, while direct storage
    # reads return the full application document. Support both shapes so
    # the repository portfolio does not silently drop measured health.
    summary = {
        "id": application.get("id"),
        "updated_at": application.get("updated_at"),
        "status": application.get("status"),
        "scan": repository.get("scan") or application.get("scan"),
        "maintainability": repository.get("maintainability") or application.get("maintainability"),
        "severity_counts": security.get("severity_counts") or application.get("severity_counts") or {},
        "total_findings": security.get("total_findings", application.get("total_findings", 0)),
        "risk_grade": security.get("risk_grade") or application.get("risk_grade"),
        "health": repository.get("health") or application.get("health"),
    }
    return summary


def _writable_repository(user, owner, name, sign_in_error, access_error):
    """Find a repository and return an authorization error when needed."""
    if user is None:
        return None, (jsonify({"success": False, "error": sign_in_error}), 401)
    repository = user.repositories.get(f"{owner}/{name}".lower())
    if repository is None:
        return None, (
            jsonify({"success": False, "error": "Application not found."}),
            404,
        )
    if not repository["can_trigger"]:
        return None, (jsonify({"success": False, "error": access_error}), 403)
    return repository, None


def _workflow_response(repository, response):
    """Translate a GitHub workflow-dispatch response into the API contract."""
    actions_url = (
        f"{repository['html_url']}/actions/workflows/{settings.GITHUB_WORKFLOW}"
    )
    if response.status_code == 204:
        return jsonify({"success": True, "actions_url": actions_url}), 202
    if response.status_code == 404:
        return jsonify(
            {
                "success": False,
                "scan_status": "unsupported",
                "error": (
                    f"The repository has no .github/workflows/{settings.GITHUB_WORKFLOW} "
                    "on its default branch. Add the SecGuard workflow first."
                ),
            }
        ), 409
    return jsonify(
        {
            "success": False,
            "error": f"GitHub refused to start the workflow (HTTP {response.status_code}).",
        }
    ), 502


def _rename_stored_applications(full_name, label):
    """Persist the display name on matching stored repository records."""
    application_names.set_name(full_name, label)
    for summary in list_applications():
        if (
            summary.get("platform") == "Repository"
            and github_auth.repository_name(summary).lower() == full_name.lower()
        ):
            record = load_application(summary["id"])
            record["name"] = label
            save_application(record)


def _previous_application(key: str) -> dict | None:
    """The last stored application record for a repository, before the current upload."""
    previous = _latest_repository_scans().get(key)
    return load_application(previous["id"]) if previous else None


def _previous_findings(key: str) -> list[dict] | None:
    """Findings of the application's latest stored scan, or None before its first scan."""
    previous = _previous_application(key)
    return (previous.get("security") or {}).get("findings") or [] if previous else None


def _dispatch_scan_notifications(application, previous_application, previous, findings, key, enabled):
    record = application.to_dict()
    try:
        notification_service.observe_application_scan(record, previous_application)
    except Exception as error:
        log.warning("SecGuard objective notification processing failed: %s", type(error).__name__)
    if not enabled:
        return
    try:
        alerts.notify_new_findings(
            _application_name(key, record), application.id, previous, findings
        )
    except Exception as error:
        log.warning("SecGuard finding notification processing failed: %s", type(error).__name__)


def _scan_ingest_failure(stage: str, error: Exception):
    """Return a safe stage code while keeping exception details out of the client response."""
    log.error(
        "SecGuard repository scan ingestion failed: stage=%s exception_type=%s",
        stage,
        type(error).__name__,
    )
    return jsonify({
        "success": False,
        "code": f"scan_ingest_{stage}_failed",
        "error": "The scan report could not be stored. Retry the scan; if it persists, provide this error code to the SecGuard administrator.",
    }), 500


def _prepare_repository_scan(payload):
    repository = payload.get("repository") if isinstance(payload, dict) else None
    repository_name = str(repository.get("name") or "").lower() if isinstance(repository, dict) else ""
    existing = _previous_application(repository_name) if repository_name else None
    application, findings = application_from_report(payload, existing)
    apply_current_policy(application.__dict__)
    return application, application.security.get("findings", [])


def _repository_scan_context(application):
    application.update_timestamp()
    key = github_auth.repository_name(application.to_dict()).lower()
    previous_application = _previous_application(key)
    notifications_enabled = alerts.enabled()
    previous = (
        (previous_application.get("security") or {}).get("findings") or []
        if previous_application and notifications_enabled else None
    )
    return key, previous_application, previous, notifications_enabled


def _persist_repository_scan(application, findings):
    try:
        save_application(application.to_dict())
    except Exception as error:
        return "persist_application", error
    try:
        save_findings(application.id, findings)
    except Exception as error:
        return "persist_findings", error
    # The upload receipt becomes replay-safe only after both the application
    # record and its findings have been persisted successfully.
    application.repository["upload_complete"] = True
    try:
        save_application(application.to_dict())
    except Exception as error:
        application.repository["upload_complete"] = False
        return "persist_upload_receipt", error
    return "", None


def _start_repository_scan_side_effects(application, findings, context):
    key, previous_application, previous, notifications_enabled = context
    try:
        ticket_sync.sync_in_background(application.to_dict(), findings)
    except Exception as error:
        log.warning(
            "SecGuard ticket sync could not be started: exception_type=%s",
            type(error).__name__,
        )
    _dispatch_scan_notifications(
        application, previous_application, previous, findings, key, notifications_enabled
    )


def _link_hybrid_target_for_repository_scan(application):
    report = application.repository if isinstance(application.repository, dict) else {}
    repository = report.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    scan = report.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    link_repository_scan(
        str(repository.get("name") or ""),
        application.id,
        {
            "repository": str(repository.get("name") or ""),
            "commit": str(scan.get("commit") or ""),
            "ref": str(scan.get("ref") or ""),
            "scan_status": "partial" if str(application.status or "").lower() == "partial" else "completed",
        },
    )


def _repository_scan_success(application):
    try:
        _link_hybrid_target_for_repository_scan(application)
    except Exception as error:
        log.warning(
            "Hybrid target scan linkage failed: exception_type=%s",
            type(error).__name__,
        )
    return jsonify(
        {
            "success": True,
            "application_id": application.id,
            "health": application.repository.get("health"),
            "summary": {
                key: value
                for key, value in application.security.items()
                if key not in ("findings", "recommendations")
            },
        }
    ), 201

def _process_repository_scan_upload(payload):
    try:
        application, findings = _prepare_repository_scan(payload)
    except ValueError:
        return jsonify({
            "success": False,
            "error": "The upload is not a valid SecGuard repository report. "
            "Generate it with 'python -m backend.repository scan'.",
        }), 400
    except Exception as error:
        return _scan_ingest_failure("report_preparation", error)

    # The exact report may already have been persisted before a previous
    # HTTP response timed out. Return the existing result without creating a
    # second history entry or repeating downstream notifications.
    if (application.repository or {}).pop("_upload_replay", False):
        return _repository_scan_success(application)

    try:
        context = _repository_scan_context(application)
    except Exception as error:
        return _scan_ingest_failure("previous_scan_lookup", error)
    stage, error = _persist_repository_scan(application, findings)
    if error:
        return _scan_ingest_failure(stage, error)
    _start_repository_scan_side_effects(application, findings, context)
    return _repository_scan_success(application)


def _ingest_repository_scan(max_bytes: int):
    if (request.content_length or 0) > max_bytes:
        return jsonify({"success": False, "error": "Repository report exceeds the upload limit."}), 413

    payload = request.get_json(silent=True)
    try:
        fingerprint = report_fingerprint(payload)
    except ValueError:
        return jsonify({
            "success": False,
            "error": "The upload is not a valid JSON SecGuard repository report.",
        }), 400

    try:
        with report_upload_lock(fingerprint) as acquired:
            if not acquired:
                response = jsonify({
                    "success": False,
                    "code": "scan_upload_in_progress",
                    "error": "An identical report is already being stored. Retry the upload shortly.",
                })
                response.headers["Retry-After"] = "10"
                return response, 503
            return _process_repository_scan_upload(payload)
    except ReportUploadLockUnavailable as error:
        log.warning(
            "SecGuard repository upload lock unavailable: exception_type=%s",
            type(error.__cause__).__name__ if error.__cause__ else type(error).__name__,
        )
        response = jsonify({
            "success": False,
            "code": "scan_upload_lock_unavailable",
            "error": "SecGuard could not coordinate this upload. Retry the report shortly.",
        })
        response.headers["Retry-After"] = "15"
        return response, 503


def _register_ingest_route(app, compatibility):
    view = require_scope(SCAN)(rate_limited(_ingest_repository_scan))
    app.add_url_rule(
        "/api/repository/scans",
        endpoint="ingest_repository_scan",
        view_func=view,
        methods=["POST"],
        defaults={"max_bytes": compatibility.MAX_MODEL_BYTES},
    )


def _register_sbom_route(app):
    @app.get("/api/applications/<application_id>/sbom")
    def repository_sbom(application_id: str):
        report = _repository_report(application_id)
        if report is None:
            return jsonify(
                {"success": False, "error": "No scan found for this application."}
            ), 404
        sbom_format = request.args.get("format", "cyclonedx").lower()
        if sbom_format not in ("cyclonedx", "spdx"):
            return jsonify(
                {"success": False, "error": "format must be 'cyclonedx' or 'spdx'."}
            ), 400
        document = cyclonedx(report) if sbom_format == "cyclonedx" else spdx(report)
        name = str(
            (report.get("repository") or {}).get("name") or application_id
        ).replace("/", "_")
        response = jsonify(document)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{name}.{sbom_format}.json"'
        )
        return response


def _is_supply_chain_rule(rule_id: str) -> bool:
    return rule_id.startswith("REPO-SUP-") or rule_id in {
        f"REPO-DEP-{number:03d}" for number in range(2, 8)
    }


def _supply_chain_findings(report):
    risk_rules = {f"REPO-DEP-{number:03d}" for number in range(2, 8)}
    return [
        item for item in report.get("findings", [])
        if item.get("rule_id", "").startswith("REPO-SUP-")
        or item.get("rule_id") in risk_rules
    ]


def _filter_supply_chain_items(items, ecosystem: str, rule_id: str = ""):
    filtered = items
    if ecosystem:
        filtered = [
            item for item in filtered
            if str((item.get("evidence") or {}).get("ecosystem") or "").lower() == ecosystem
        ]
    if rule_id:
        filtered = [item for item in filtered if item.get("rule_id") == rule_id]
    return filtered


def _register_supply_chain_route(app):
    @app.get("/api/applications/<application_id>/supply-chain")
    @rate_limited
    def repository_supply_chain(application_id: str):
        report = _repository_report(application_id)
        if report is None:
            return jsonify({"success": False, "error": "No scan found for this application."}), 404
        ecosystem = request.args.get("ecosystem", "").strip().lower()
        rule_id = request.args.get("rule_id", "").strip().upper()
        if rule_id and not _is_supply_chain_rule(rule_id):
            return jsonify({"success": False, "error": "Unsupported supply-chain rule filter."}), 400
        findings = _filter_supply_chain_items(_supply_chain_findings(report), ecosystem, rule_id)
        dependencies = report.get("dependencies", [])
        if ecosystem:
            dependencies = [
                item for item in dependencies
                if str(item.get("ecosystem") or "").lower() == ecosystem
            ]
        supply_chain = report.get("supply_chain") or {}
        return jsonify({
            "success": True,
            "policy": supply_chain.get("policy", {}),
            "suppressed_findings": supply_chain.get("suppressed_findings", []),
            "findings": findings,
            "dependencies": dependencies,
            "filters": {"ecosystem": ecosystem, "rule_id": rule_id},
        })



def _repository_history_access_error(application):
    if application.get("platform") != "Repository":
        return jsonify({
            "success": False,
            "error": "Health history is only available for repository scans.",
        }), 409
    if not github_auth.enabled():
        return None
    user = github_auth.current_user()
    if user is None:
        return jsonify({
            "success": False,
            "error": "Sign in with GitHub to view scan history.",
        }), 401
    repository_name = github_auth.repository_name(application).lower()
    if repository_name not in github_auth.readable_keys(user):
        return jsonify({
            "success": False,
            "error": "Repository is not accessible to your signed-in GitHub account.",
        }), 404
    return None


def _history_report(snapshot: dict) -> dict:
    value = snapshot.get("repository")
    return value if isinstance(value, dict) else {}


def _history_health(snapshot: dict, report: dict) -> dict | None:
    value = report.get("health")
    if not isinstance(value, dict):
        value = snapshot.get("health")
    return value if isinstance(value, dict) else None


def _history_scan(snapshot: dict, report: dict) -> dict:
    value = report.get("scan")
    if not isinstance(value, dict):
        value = snapshot.get("scan")
    return value if isinstance(value, dict) else {}


def _health_history_entry(record: dict, snapshot: dict) -> dict | None:
    report = _history_report(snapshot)
    health = _history_health(snapshot, report)
    if health is None:
        return None
    scan = _history_scan(snapshot, report)
    repository = report.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    return {
        "application_id": record.get("id"),
        "scan_id": snapshot.get("scan_id") or snapshot.get("id"),
        "scan_date": snapshot.get("updated_at") or "",
        "status": scan.get("status") or snapshot.get("status", "unknown"),
        "commit": repository.get("commit") or "",
        "health": health,
    }


def _repository_health_snapshots(record: dict, report: dict) -> list[dict]:
    snapshots = list(report.get("scan_history") or [])
    snapshots.append({
        "id": record.get("id"),
        "scan_id": report.get("scan_id") or record.get("id"),
        "updated_at": record.get("updated_at") or record.get("created_at") or "",
        "status": record.get("status", "unknown"),
        "repository": {
            "repository": report.get("repository") or {},
            "scan": report.get("scan") or {},
            "health": report.get("health") or {},
        },
    })
    return snapshots[-50:]


def _repository_health_history_record(
    application_id: str, repository_name: str
) -> list[dict]:
    record = load_application(application_id)
    if github_auth.repository_name(record).lower() != repository_name:
        return []
    report = record.get("repository") or {}
    entries = []
    for snapshot in _repository_health_snapshots(record, report):
        entry = _health_history_entry(record, snapshot)
        if entry is not None:
            entries.append(entry)
    return entries


def _repository_health_history_records(repository_name: str) -> list[dict]:
    candidates = [
        item for item in list_applications()
        if item.get("platform") == "Repository"
    ]
    history = []
    for item in candidates:
        history.extend(_repository_health_history_record(str(item.get("id") or ""), repository_name))
    return sorted(history, key=lambda item: str(item["scan_date"]))


def _register_repository_health_history_route(app):
    @app.get("/api/applications/<application_id>/health-history")
    @rate_limited
    def repository_health_history(application_id: str):
        if not application_exists(application_id):
            return jsonify({
                "success": False,
                "error": "Application not found.",
            }), 404
        selected = load_application(application_id)
        error = _repository_history_access_error(selected)
        if error:
            return error
        repository_name = github_auth.repository_name(selected).lower()
        history = _repository_health_history_records(repository_name)
        return jsonify({"success": True, "history": history})

def _register_quality_route(app):
    @app.get("/api/applications/<application_id>/quality")
    def repository_quality(application_id: str):
        report = _repository_report(application_id)
        if report is None:
            return jsonify(
                {"success": False, "error": "No scan found for this application."}
            ), 404
        return jsonify(
            {
                "success": True,
                "quality": report.get("quality") or {},
                "health": report.get("health") or {},
            }
        )


def _team_granted_items(user, latest: dict[str, dict]) -> list[dict]:
    """Read-only entries for scanned applications the user reaches only through team membership."""
    return [
        {
            "name": github_auth.repository_name(latest[key]) or key,
            "private": None,
            "html_url": "",
            "default_branch": "",
            "description": "",
            "can_trigger": False,
            "can_rename": False,
            "display_name": _application_name(key, latest[key]),
            "latest_scan": _scan_summary(latest[key]),
        }
        for key in sorted(github_auth.readable_keys(user) - set(user.repositories))
        if key in latest
    ]


def _managed_repositories(user):
    """Load the repositories explicitly registered by this signed-in user."""
    stored = session_store.get("managed_repositories", user.login) or {}
    return set(stored.get("repositories") or [])


def _save_managed_repositories(user, repositories):
    """Persist the user's application portfolio independently of the login session."""
    session_store.put(
        "managed_repositories",
        user.login,
        {"repositories": sorted(set(repositories)), "expires": 4102444800},
    )


def _repository_from_url(value):
    """Accept only canonical HTTPS GitHub repository URLs."""
    import re

    match = re.fullmatch(
        r"https://(?:www\.)?github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?",
        str(value or "").strip(),
        re.IGNORECASE,
    )
    return f"{match.group(1)}/{match.group(2)}" if match else None

def _scanned_repository_item(key, application, user):
    repository = user.repositories.get(key) or {}
    can_trigger = bool(repository.get("can_trigger"))
    return {
        "name": github_auth.repository_name(application) or key,
        "private": repository.get("private"),
        "html_url": repository.get("html_url", ""),
        "default_branch": repository.get("default_branch", ""),
        "description": repository.get("description", ""),
        "can_trigger": can_trigger,
        "can_rename": can_trigger,
        "registered": False,
        "display_name": _application_name(key, application),
        "latest_scan": _scan_summary(application),
    }


def _local_repository_items(latest):
    return [
        {
            "name": application.get("repository") or application.get("name"),
            "private": None,
            "html_url": "",
            "default_branch": "",
            "description": "",
            "can_trigger": False,
            "can_rename": True,
            "display_name": _application_name(key, application),
            "latest_scan": _scan_summary(application),
        }
        for key, application in latest.items()
    ]


def _registered_repository_items(user, latest):
    registered = _managed_repositories(user)
    eligible_for_oidc = {
        key.lower()
        for key in registered
        if (
            (repository := user.repositories.get(key.lower())) is not None
            and repository.get("can_trigger")
        )
    }
    from backend.security import github_oidc

    github_oidc.sync_registered_repositories(
        registered,
        eligible_for_oidc,
        user.login,
        {
            key.lower(): str(repository.get("default_branch") or "main")
            for key, repository in user.repositories.items()
            if key.lower() in {item.lower() for item in registered}
        },
    )
    items = [
        {
            **repository,
            "can_rename": repository["can_trigger"],
            "registered": True,
            "display_name": _application_name(key, latest.get(key)),
            "latest_scan": _scan_summary(latest.get(key)),
        }
        for key, repository in user.repositories.items()
        if key in registered
    ]
    return items


def _append_missing_repository_items(items, user, latest, allowed):
    known = {str(item.get("name") or "").lower() for item in items}
    for key in sorted(allowed - known):
        application = latest.get(key)
        if application is not None:
            items.append(_scanned_repository_item(key, application, user))


def _user_repository_items(user, latest):
    """Show every stored application to every signed-in user, without role filtering."""
    items = _registered_repository_items(user, latest)
    _append_missing_repository_items(items, user, latest, set(latest))
    return items


def _repository_portfolio_payload(items):
    objectives = objective_store.load()
    teams = team_store.load()
    for item in items:
        item["teams"] = teams_for(str(item["name"]), teams)
        if item["latest_scan"] is not None:
            item["latest_scan"]["objectives"] = evaluate(objectives, item["latest_scan"])
    items.sort(key=lambda item: (item["latest_scan"] is None, str(item["name"]).lower()))
    health = portfolio_health([
        {"name": item.get("display_name") or item.get("name"), "health": (item.get("latest_scan") or {}).get("health")}
        for item in items
    ])
    return {
        "success": True,
        "github_enabled": github_auth.enabled(),
        "objectives": objectives,
        "repositories": items,
        "health": health,
    }


def _register_repositories_route(app):
    @app.get("/api/repositories")
    def repositories():
        latest = _latest_repository_scans()
        if not github_auth.enabled():
            items = _local_repository_items(latest)
        else:
            user = github_auth.current_user()
            if user is None:
                return jsonify({"success": False, "error": "Sign in with GitHub to see your applications."}), 401
            items = _user_repository_items(user, latest)
        return jsonify(_repository_portfolio_payload(items))


def _registration_error(user, full_name):
    """Return the repository and an API error when registration is not allowed."""
    if user is None:
        return None, (jsonify({"success": False, "error": "Sign in with GitHub first."}), 401)
    if not full_name:
        return None, (jsonify({"success": False, "error": "Enter a valid GitHub repository URL, such as https://github.com/owner/repository."}), 400)
    repository = user.repositories.get(full_name.lower())
    if repository is None:
        return None, (jsonify({"success": False, "error": "This repository is not accessible to your signed-in GitHub account."}), 404)
    if not repository.get("can_trigger"):
        return None, (jsonify({"success": False, "error": "You need write access to register and run scans for this repository."}), 403)
    return repository, None


def _install_registration_workflow(user, repository):
    """Install or validate the repository workflow and normalize GitHub errors."""
    try:
        return github_workflow.ensure_workflow(github_auth, user, repository), None
    except github_workflow.WorkflowInstallError as error:
        if error.status_code in (403, 404):
            message = (
                "GitHub did not allow workflow installation. Reconnect SecGuard "
                "and approve the GitHub 'workflow' permission, then try again."
            )
            return None, (jsonify({"success": False, "error": message}), 403)
        return None, (jsonify({
            "success": False,
            "error": "SecGuard could not install the workflow. Try again later.",
        }), 502)
    except github_auth.requests.RequestException:
        return None, (jsonify({
            "success": False,
            "error": "Could not reach GitHub while installing the SecGuard workflow. Try again.",
        }), 502)


def _start_initial_repository_scan(user, repository, workflow):
    """Dispatch the first scan only when the workflow can upload trusted results."""
    required = ("daily_schedule", "manual_dispatch", "push_default_branch", "cancel_previous_runs", "oidc_upload", "default_branch_checkout", "submodules", "timeout_minutes", "secguard_action_current")
    if not all(workflow.get(flag) for flag in required):
        return False
    try:
        return github_auth.dispatch_workflow(user, repository).status_code == 204
    except github_auth.requests.RequestException:
        return False


def _register_repository_application_route(app):
    @app.post("/api/repositories/register")
    @rate_limited
    def register_repository_application():
        payload, error = json_object_body("Repository registration body must be a JSON object.")
        if error:
            return error
        user = github_auth.current_user()
        full_name = _repository_from_url(payload.get("url"))
        repository, error = _registration_error(user, full_name)
        if error:
            return error
        workflow, error = _install_registration_workflow(user, repository)
        if error:
            return error

        registered = _managed_repositories(user)
        registered.add(full_name.lower())
        _save_managed_repositories(user, registered)
        from backend.security import github_oidc
        github_oidc.trust_repository(repository["name"], user.login, repository.get("default_branch") or "main")

        first_scan_started = _start_initial_repository_scan(user, repository, workflow)
        scan_actions_url = (
            f"{repository['html_url']}/actions/workflows/{settings.GITHUB_WORKFLOW}"
        )
        return jsonify({
            "success": True,
            "repository": repository["name"],
            **workflow,
            "first_scan_started": first_scan_started,
            "scan_actions_url": scan_actions_url,
            "schedule_time": "06:00 UTC (08:00 South Africa time)",
        }), 201


def _register_repository_unregistration_route(app):
    @app.delete("/api/repositories/<owner>/<name>/registration")
    def unregister_repository_application(owner, name):
        user = github_auth.current_user()
        if user is None:
            return jsonify({"success": False, "error": "Sign in with GitHub first."}), 401
        full_name = f"{owner}/{name}".lower()
        registered = _managed_repositories(user)
        if full_name not in registered:
            return jsonify({"success": False, "error": "Application is not registered."}), 404
        registered.remove(full_name)
        _save_managed_repositories(user, registered)
        from backend.security import github_oidc
        github_oidc.untrust_repository(full_name, user.login)
        return jsonify({"success": True})


def _register_application_management_routes(app):
    _register_repository_application_route(app)
    _register_repository_unregistration_route(app)

def _register_refresh_route(app):
    @app.post("/api/repositories/refresh")
    @rate_limited
    def refresh_repositories():
        user = github_auth.current_user()
        if user is None:
            return jsonify(
                {"success": False, "error": "Sign in with GitHub first."}
            ), 401
        try:
            github_auth.refresh_repositories(user)
        except (github_auth.requests.RequestException, ValueError):
            return jsonify(
                {"success": False, "error": "Could not reach GitHub."}
            ), 502
        return jsonify({"success": True, "repositories": len(user.repositories)})


def _refresh_one_registered_workflow(user, repository_key):
    repository = user.repositories.get(repository_key.lower())
    if repository is None:
        return "skipped", {"repository": repository_key, "reason": "not accessible to the signed-in GitHub account"}
    if not repository.get("can_trigger"):
        return "skipped", {"repository": repository_key, "reason": "write access is required to update workflow files"}
    try:
        workflow = github_workflow.ensure_workflow(github_auth, user, repository)
    except github_workflow.WorkflowInstallError as error:
        reason = (
            "GitHub denied workflow access; reconnect SecGuard and approve the GitHub workflow permission."
            if error.status_code in (403, 404)
            else "SecGuard could not safely update this workflow."
        )
        return "failed", {"repository": repository_key, "reason": reason}
    except github_auth.requests.RequestException:
        return "failed", {"repository": repository_key, "reason": "GitHub could not be reached while checking this workflow"}

    issues = github_workflow.manual_scan_issues(workflow)
    if issues:
        return "incomplete", {"repository": repository_key, "issues": issues}
    if workflow.get("workflow_updated") or workflow.get("workflow_created"):
        return "updated", repository_key
    return "current", repository_key


def _refresh_workflow_batch(user, offset: int, page_size: int = 25) -> dict:
    registered = sorted(_managed_repositories(user))
    batch = registered[offset:offset + page_size]
    results = {key: [] for key in ("updated", "current", "incomplete", "skipped", "failed")}
    for repository_key in batch:
        outcome, value = _refresh_one_registered_workflow(user, repository_key)
        results[outcome].append(value)
    next_offset = offset + len(batch)
    remaining = max(0, len(registered) - next_offset)
    return {
        "success": True,
        "offset": offset,
        "checked": len(batch),
        "total_registered": len(registered),
        **results,
        "next_offset": next_offset if remaining else None,
        "remaining": remaining,
    }


def _register_refresh_workflows_route(app):
    @app.post("/api/repositories/refresh-workflows")
    @rate_limited
    def refresh_registered_workflows():
        """Upgrade known generated workflow pins across registered writable repositories."""
        user = github_auth.current_user()
        if user is None:
            return jsonify({"success": False, "error": "Sign in with GitHub first."}), 401
        try:
            offset = int(request.args.get("offset", "0"))
        except (TypeError, ValueError):
            offset = -1
        if offset < 0:
            return jsonify({"success": False, "error": "offset must be a non-negative integer."}), 400
        return jsonify(_refresh_workflow_batch(user, offset))


def _register_scan_route(app):
    @app.post("/api/repositories/<owner>/<name>/scan")
    @rate_limited
    def trigger_repository_scan(owner: str, name: str):
        user = github_auth.current_user()
        repository, error = _writable_repository(
            user,
            owner,
            name,
            "Sign in with GitHub to start a scan.",
            "Starting a scan needs write access to the application's GitHub repository.",
        )
        if error:
            return error

        # Inspect the file on the repository's current default branch before
        # every manual dispatch. This safely upgrades known generated pins
        # without replacing customer-specific workflow settings.
        workflow, error = _install_registration_workflow(user, repository)
        if error:
            return error
        workflow_issues = github_workflow.manual_scan_issues(workflow)
        if workflow_issues:
            return jsonify({
                "success": False,
                "code": "workflow_not_ready",
                "error": "The repository's secguard.yml is missing required scan capabilities.",
                "workflow_path": github_workflow.WORKFLOW_PATH,
                "workflow_updated": workflow.get("workflow_updated", False),
                "workflow_issues": workflow_issues,
                "workflow_status": workflow,
                "actions_url": f"{repository['html_url']}/actions",
            }), 409

        try:
            response = github_auth.dispatch_workflow(user, repository)
        except github_auth.requests.RequestException:
            return jsonify(
                {"success": False, "error": "Could not reach GitHub while starting the scan."}
            ), 502
        if response.status_code == 204:
            return jsonify({
                "success": True,
                "actions_url": f"{repository['html_url']}/actions/workflows/{settings.GITHUB_WORKFLOW}",
                "workflow_path": github_workflow.WORKFLOW_PATH,
                "workflow_created": workflow.get("workflow_created", False),
                "workflow_updated": workflow.get("workflow_updated", False),
                "workflow_status": workflow,
            }), 202
        return _workflow_response(repository, response)


def _register_scan_status_route(app):
    @app.get("/api/repositories/<owner>/<name>/scan-status")
    @rate_limited
    def repository_scan_status(owner: str, name: str):
        user = github_auth.current_user()
        if user is None:
            return jsonify({"success": False, "error": "Sign in with GitHub to view scan progress."}), 401
        repository = user.repositories.get(f"{owner}/{name}".lower())
        if repository is None:
            return jsonify({"success": False, "error": "Repository is not accessible to your signed-in GitHub account."}), 404
        try:
            run = github_auth.workflow_scan_status(user, repository)
        except github_auth.requests.RequestException:
            return jsonify({"success": False, "error": "Could not retrieve GitHub Actions scan status."}), 502
        return jsonify({"success": True, "run": run})


def _register_required_check_status_route(app):
    @app.get("/api/repositories/<owner>/<name>/required-check-status")
    @rate_limited
    def repository_required_check_status(owner: str, name: str):
        user = github_auth.current_user()
        if user is None:
            return jsonify({"success": False, "error": "Sign in with GitHub to inspect required checks."}), 401
        repository = user.repositories.get(f"{owner}/{name}".lower())
        if repository is None:
            return jsonify({"success": False, "error": "Repository is not accessible to your signed-in GitHub account."}), 404
        sha = str(request.args.get("sha") or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return jsonify({"success": False, "error": "Provide a full 40-character commit SHA in the sha query parameter."}), 400
        try:
            diagnostic = github_auth.required_check_status(user, repository, sha.lower())
        except github_auth.requests.RequestException:
            return jsonify({"success": False, "error": "Could not retrieve GitHub required-check status."}), 502
        return jsonify({"success": True, "commit": sha.lower(), "diagnostic": diagnostic})


def _register_rename_route(app):
    @app.put("/api/repositories/<owner>/<name>/name")
    def rename_repository_application(owner: str, name: str):
        payload, error = json_object_body("Application rename body must be a JSON object.")
        if error:
            return error
        full_name = f"{owner}/{name}"
        if github_auth.enabled():
            user = github_auth.current_user()
            repository, error = _writable_repository(
                user,
                owner,
                name,
                "Sign in with GitHub to rename an application.",
                "Renaming needs write access to the application's GitHub repository.",
            )
            if error:
                return error
            full_name = repository["name"]
        elif not request_is_authorized():
            return jsonify(
                {
                    "success": False,
                    "error": "Unauthorized. Set SECGUARD_API_TOKEN and send it as 'X-API-Key'.",
                }
            ), 401
        value = payload.get("name")
        problem = application_names.name_problem(value)
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        label = application_names.normalise(value)
        _rename_stored_applications(full_name, label)
        return jsonify({"success": True, "name": label})


def register_routes(app, compatibility):
    _register_ingest_route(app, compatibility)
    _register_sbom_route(app)
    _register_quality_route(app)
    _register_repository_health_history_route(app)
    _register_supply_chain_route(app)
    _register_repositories_route(app)
    _register_application_management_routes(app)
    _register_refresh_route(app)
    _register_refresh_workflows_route(app)
    _register_scan_route(app)
    _register_scan_status_route(app)
    _register_required_check_status_route(app)
    _register_rename_route(app)
