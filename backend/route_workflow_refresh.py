"""Routes for safely refreshing registered repository scan workflows."""

from flask import jsonify, request

from backend.security import github_auth, github_workflow
from backend.security.rate_limit import rate_limited


def _refresh_one(user, repository_key):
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
    return _workflow_outcome(repository_key, workflow)


def _workflow_outcome(repository_key, workflow):
    issues = github_workflow.manual_scan_issues(workflow)
    if issues:
        return "incomplete", {"repository": repository_key, "issues": issues}
    if workflow.get("workflow_updated") or workflow.get("workflow_created"):
        return "updated", repository_key
    return "current", repository_key


def _refresh_batch(user, offset, managed_repositories, page_size=25):
    registered = sorted(managed_repositories(user))
    batch = registered[offset:offset + page_size]
    results = {key: [] for key in ("updated", "current", "incomplete", "skipped", "failed")}
    for repository_key in batch:
        outcome, value = _refresh_one(user, repository_key)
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


def _valid_offset():
    try:
        offset = int(request.args.get("offset", "0"))
    except (TypeError, ValueError):
        return None
    return offset if offset >= 0 else None


def register_refresh_workflows_route(app, managed_repositories):
    @app.post("/api/repositories/refresh-workflows")
    @rate_limited
    def refresh_registered_workflows():
        """Upgrade known generated workflow pins across registered writable repositories."""
        user = github_auth.current_user()
        if user is None:
            return jsonify({"success": False, "error": "Sign in with GitHub first."}), 401
        offset = _valid_offset()
        if offset is None:
            return jsonify({"success": False, "error": "offset must be a non-negative integer."}), 400
        return jsonify(_refresh_batch(user, offset, managed_repositories))
