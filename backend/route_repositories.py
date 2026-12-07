"""HTTP routes for repository scans, health, and GitHub workflow actions."""

from datetime import datetime, timezone
from urllib.parse import urlencode

from flask import jsonify, request

from backend.config import settings
from backend.notifications import alerts
from backend.portfolio.applications import application_name as _application_name
from backend.portfolio.applications import (
    latest_repository_scans as _latest_repository_scans,
)
from backend.portfolio.objectives import evaluate
from backend.portfolio.teams import teams_for
from backend.repository.ingest import application_from_report
from backend.request_validation import json_object_body
from backend.repository.sbom import cyclonedx, spdx
from backend.security import github_auth, github_workflow
from backend.security.auth import SCAN, request_is_authorized, require_scope
from backend.security.rate_limit import rate_limited
from backend.storage import application_names
from backend.storage import objectives as objective_store
from backend.storage import sessions as session_store
from backend.storage import teams as team_store
from backend.storage.findings import save_findings
from backend.storage.scans import (
    application_exists,
    list_applications,
    load_application,
    save_application,
)
from backend.tickets import sync as ticket_sync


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
    return {
        key: application.get(key)
        for key in (
            "id",
            "updated_at",
            "health",
            "maintainability",
            "severity_counts",
            "total_findings",
            "risk_grade",
            "status",
        )
    } | {
        "scan": (application.get("repository") or {}).get("scan") or {},
        "repository": (application.get("repository") or {}).get("repository") or {},
    }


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


def _previous_findings(key: str) -> list[dict] | None:
    """Findings of the application's latest stored scan, or None before its first scan."""
    previous = _latest_repository_scans().get(key)
    if previous is None:
        return None
    return (load_application(previous["id"]).get("security") or {}).get("findings") or []


def _register_ingest_route(app, compatibility):
    @app.post("/api/repository/scans")
    @require_scope(SCAN)
    @rate_limited
    def ingest_repository_scan():
        if (request.content_length or 0) > compatibility.MAX_MODEL_BYTES:
            return jsonify(
                {
                    "success": False,
                    "error": "Repository report exceeds the upload limit.",
                }
            ), 413
        try:
            application, findings = application_from_report(
                request.get_json(silent=True)
            )
        except ValueError:
            return jsonify(
                {
                    "success": False,
                    "error": "The upload is not a valid SecGuard repository report. "
                    "Generate it with 'python -m backend.repository scan'.",
                }
            ), 400
        application.update_timestamp()
        key = github_auth.repository_name(application.to_dict()).lower()
        previous = _previous_findings(key) if alerts.enabled() else None
        save_application(application.to_dict())
        save_findings(application.id, findings)
        ticket_sync.sync_in_background(application.to_dict(), findings)
        if alerts.enabled():
            alerts.notify_new_findings(
                _application_name(key, application.to_dict()), application.id, previous, findings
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
    return {"success": True, "github_enabled": github_auth.enabled(), "objectives": objectives, "repositories": items}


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
    required = ("daily_schedule", "manual_dispatch", "oidc_upload", "default_branch_checkout")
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
            from backend.security import github_oidc
            for full_name in _managed_repositories(user):
                repository = user.repositories.get(full_name)
                if repository:
                    github_oidc.trust_repository(
                        repository["name"],
                        user.login,
                        repository.get("default_branch") or "main",
                    )
        except (github_auth.requests.RequestException, ValueError):
            return jsonify(
                {"success": False, "error": "Could not reach GitHub."}
            ), 502
        return jsonify({"success": True, "repositories": len(user.repositories)})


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
        try:
            response = github_auth.dispatch_workflow(user, repository)
        except github_auth.requests.RequestException:
            return jsonify(
                {"success": False, "error": "Could not reach GitHub."}
            ), 502
        return _workflow_response(repository, response)



def _parse_scan_since(value: str):
    if not value:
        return None, ""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None, "since must be an ISO-8601 timestamp."
    if parsed.tzinfo is None:
        return None, "since must include a timezone."
    return parsed.astimezone(timezone.utc), ""


def _failed_workflow_steps(user, repository, run_id):
    path = f"/repos/{repository['name']}/actions/runs/{run_id}/jobs?per_page=100"
    try:
        response = github_auth._api("GET", path, user.token)
        if response.status_code != 200:
            return []
        jobs = (response.json() or {}).get("jobs") or []
        return [
            {
                "job": str(job.get("name") or "Scan job"),
                "step": str(step.get("name") or "Unknown step"),
            }
            for job in jobs
            for step in (job.get("steps") or [])
            if step.get("conclusion") == "failure"
        ]
    except (github_auth.requests.RequestException, ValueError, TypeError):
        return []


def _register_scan_status_route(app):
    @app.get("/api/repositories/<owner>/<name>/scan/status")
    @rate_limited
    def repository_scan_status(owner: str, name: str):
        user = github_auth.current_user()
        repository, error = _writable_repository(
            user,
            owner,
            name,
            "Sign in with GitHub to view scan status.",
            "You need write access to view this repository's workflow status.",
        )
        if error:
            return error
        since, problem = _parse_scan_since(str(request.args.get("since") or ""))
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        event = str(request.args.get("event") or "workflow_dispatch").strip().lower()
        if event not in {"workflow_dispatch", "schedule", "push", "pull_request"}:
            return jsonify({"success": False, "error": "event must be workflow_dispatch, schedule, push or pull_request."}), 400
        query = urlencode({
            "branch": repository.get("default_branch") or "main",
            "event": event,
            "per_page": 20,
        })
        path = (
            f"/repos/{repository['name']}/actions/workflows/"
            f"{settings.GITHUB_WORKFLOW}/runs?{query}"
        )
        try:
            response = github_auth._api("GET", path, user.token)
        except github_auth.requests.RequestException:
            return jsonify({"success": False, "error": "Could not reach GitHub to retrieve scan status."}), 502
        if response.status_code != 200:
            return jsonify({
                "success": False,
                "error": "GitHub could not read this repository's SecGuard workflow runs. Check the workflow file and GitHub permissions.",
                "github_status": response.status_code,
            }), 502
        runs = (response.json() or {}).get("workflow_runs") or []
        candidates = []
        for run in runs:
            created = str(run.get("created_at") or "")
            try:
                created_at = datetime.fromisoformat(created.replace("Z", "+00:00"))
            except ValueError:
                continue
            if since is None or created_at.astimezone(timezone.utc) >= since:
                candidates.append(run)
        if not candidates:
            return jsonify({
                "success": True,
                "status": "queued",
                "conclusion": None,
                "default_branch": repository.get("default_branch") or "main",
                "message": "GitHub has not published the workflow run yet.",
            })
        run = max(candidates, key=lambda item: str(item.get("created_at") or ""))
        workflow_status = str(run.get("status") or "queued")
        conclusion = str(run.get("conclusion") or "")
        if workflow_status != "completed":
            state = "in_progress" if workflow_status == "in_progress" else "queued"
        elif conclusion == "success":
            state = "completed"
        elif conclusion == "cancelled":
            state = "cancelled"
        else:
            state = "failed"
        failures = (
            _failed_workflow_steps(user, repository, run.get("id"))
            if state == "failed" and run.get("id")
            else []
        )
        return jsonify({
            "success": True,
            "status": state,
            "conclusion": conclusion or None,
            "run_id": run.get("id"),
            "run_url": run.get("html_url") or "",
            "created_at": run.get("created_at") or "",
            "updated_at": run.get("updated_at") or "",
            "default_branch": repository.get("default_branch") or "main",
            "event": run.get("event") or event,
            "failure_steps": failures,
            "message": (
                "Scan workflow completed successfully."
                if state == "completed"
                else "Scan workflow was cancelled."
                if state == "cancelled"
                else "Scan workflow failed."
                if state == "failed"
                else "Scan workflow is running."
                if state == "in_progress"
                else "Scan workflow is queued."
            ),
        })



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
    _register_repositories_route(app)
    _register_application_management_routes(app)
    _register_refresh_route(app)
    _register_scan_route(app)
    _register_scan_status_route(app)
    _register_rename_route(app)
