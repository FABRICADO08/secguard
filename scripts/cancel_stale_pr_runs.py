"""Cancel obsolete queued GitHub Actions runs for the current pull request only."""

from __future__ import annotations

import json
import os
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.parse import urlencode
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
        with urlopen(request, timeout=10) as response:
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


from dataclasses import dataclass


@dataclass(frozen=True)
class CleanupConfig:
    repository: str
    pull_number: int
    head_sha: str
    head_ref: str
    token: str


@dataclass(frozen=True)
class CleanupContext:
    pull_number: int
    head_sha: str
    root: str
    token: str
    request_json: Callable[[str, str, str], dict[str, Any]]
    max_cancellations: int


def _cancel_one_stale_run(run: dict[str, Any], context: CleanupContext) -> int | None:
    if not _belongs_to_pull_request(run, context.pull_number):
        return None
    if _uses_current_head(run, context.pull_number, context.head_sha):
        return None
    if run.get("status") not in ACTIVE_STATES:
        return None
    run_id = int(run["id"])
    response = context.request_json(
        "POST", f"{context.root}/{run_id}/cancel", context.token
    )
    if response.get("_cleanup_skipped") or int(response.get("status", 202)) >= 400:
        return None
    return run_id


def _cancel_stale_runs_on_page(
    runs: list[dict[str, Any]], context: CleanupContext
) -> list[int]:
    cancelled = []
    for run in runs:
        if len(cancelled) >= context.max_cancellations:
            break
        run_id = _cancel_one_stale_run(run, context)
        if run_id is not None:
            cancelled.append(run_id)
    return cancelled


def cancel_stale_pr_runs(
    config: CleanupConfig,
    *,
    request_json: Callable[[str, str, str], dict[str, Any]] = _github_request,
    max_cancellations: int = 10,
) -> list[int]:
    """Cancel a bounded number of stale runs for this PR's branch only."""
    if (
        not config.repository
        or "/" not in config.repository
        or config.pull_number <= 0
        or not config.head_sha
        or not config.head_ref
        or not config.token
    ):
        raise ValueError("repository, pull_number, head_sha, head_ref and token are required.")
    if max_cancellations <= 0:
        raise ValueError("max_cancellations must be positive.")

    root = f"https://api.github.com/repos/{config.repository}/actions/runs"
    query = urlencode({"branch": config.head_ref, "per_page": 100})
    payload = request_json("GET", f"{root}?{query}", config.token)
    if payload.get("_cleanup_skipped"):
        return []
    context = CleanupContext(
        config.pull_number, config.head_sha, root, config.token,
        request_json, max_cancellations,
    )
    return _cancel_stale_runs_on_page(payload.get("workflow_runs") or [], context)


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    pull_number = int(os.environ.get("PR_NUMBER", "0"))
    head_sha = os.environ.get("PR_HEAD_SHA", "")
    head_ref = os.environ.get("PR_HEAD_REF", "")
    token = os.environ.get("GH_TOKEN", "")
    cancelled = cancel_stale_pr_runs(
        CleanupConfig(repository, pull_number, head_sha, head_ref, token)
    )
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
