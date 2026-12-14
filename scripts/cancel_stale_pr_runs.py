"""Cancel obsolete queued GitHub Actions runs for the current pull request only."""

from __future__ import annotations

import json
import os
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ACTIVE_STATES = {"queued", "in_progress", "waiting", "requested", "pending"}
API_VERSION = "2022-11-28"


def _github_request(method: str, url: str, token: str) -> dict[str, Any]:
    request = Request(
        url,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "SecGuard-stale-pr-run-cleanup",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            if method == "GET":
                return json.loads(response.read().decode("utf-8"))
            return {"status": response.status}
    except HTTPError as error:
        # This is an optional runner-optimization. Concurrency cancellation is
        # already enforced by the workflow, so API policy denials must not fail CI.
        if error.code in {401, 403, 404}:
            return {
                "workflow_runs": [],
                "status": error.code,
                "_cleanup_skipped": True,
            }
        raise


def _belongs_to_pull_request(run: dict[str, Any], pull_number: int) -> bool:
    if run.get("event") != "pull_request":
        return False
    pull_requests = run.get("pull_requests") or []
    return any(int(item.get("number") or 0) == pull_number for item in pull_requests)


def _uses_current_head(run: dict[str, Any], pull_number: int, head_sha: str) -> bool:
    if run.get("head_sha") == head_sha:
        return True
    pull_requests = run.get("pull_requests") or []
    return any(
        int(item.get("number") or 0) == pull_number
        and (item.get("head") or {}).get("sha") == head_sha
        for item in pull_requests
    )


def _cancel_one_stale_run(
    run: dict[str, Any],
    pull_number: int,
    head_sha: str,
    root: str,
    token: str,
    request_json: Callable[[str, str, str], dict[str, Any]],
) -> int | None:
    if not _belongs_to_pull_request(run, pull_number):
        return None
    if _uses_current_head(run, pull_number, head_sha):
        return None
    if run.get("status") not in ACTIVE_STATES:
        return None
    run_id = int(run["id"])
    response = request_json("POST", f"{root}/{run_id}/cancel", token)
    if response.get("_cleanup_skipped") or int(response.get("status", 202)) >= 400:
        return None
    return run_id


def _cancel_stale_runs_on_page(
    runs: list[dict[str, Any]],
    pull_number: int,
    head_sha: str,
    root: str,
    token: str,
    request_json: Callable[[str, str, str], dict[str, Any]],
) -> list[int]:
    cancelled = []
    for run in runs:
        run_id = _cancel_one_stale_run(
            run, pull_number, head_sha, root, token, request_json
        )
        if run_id is not None:
            cancelled.append(run_id)
    return cancelled


def cancel_stale_pr_runs(
    repository: str,
    pull_number: int,
    head_sha: str,
    token: str,
    *,
    request_json: Callable[[str, str, str], dict[str, Any]] = _github_request,
    max_pages: int = 20,
) -> list[int]:
    """Cancel only older active runs explicitly associated with this PR."""
    if not repository or "/" not in repository:
        raise ValueError("repository must use owner/name form.")
    if pull_number <= 0 or not head_sha or not token:
        raise ValueError("pull_number, head_sha and token are required.")

    root = f"https://api.github.com/repos/{repository}/actions/runs"
    cancelled: list[int] = []
    for page in range(1, max_pages + 1):
        url = f"{root}?per_page=100&page={page}"
        payload = request_json("GET", url, token)
        if payload.get("_cleanup_skipped"):
            break
        runs = payload.get("workflow_runs") or []
        cancelled.extend(
            _cancel_stale_runs_on_page(
                runs, pull_number, head_sha, root, token, request_json
            )
        )
        if len(runs) < 100:
            break
    return cancelled


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    pull_number = int(os.environ.get("PR_NUMBER", "0"))
    head_sha = os.environ.get("PR_HEAD_SHA", "")
    token = os.environ.get("GH_TOKEN", "")
    cancelled = cancel_stale_pr_runs(repository, pull_number, head_sha, token)
    if cancelled:
        print(f"Cancelled {len(cancelled)} stale run(s) for PR #{pull_number}.")
    else:
        print(
            "No stale runs were cancelled; this cleanup is best-effort and "
            "same-PR concurrency cancellation remains enabled."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
