"""Classify required GitHub Actions check states for branch-protection diagnostics."""

from __future__ import annotations

from typing import Any


REQUIRED_CHECK_NAME = "SecGuard PR gate"


def _latest(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    return max(items, key=lambda item: str(item.get("started_at") or item.get("created_at") or "")) if items else None


def _failed_step_names(jobs: list[dict[str, Any]]) -> set[str]:
    return {
        str(step.get("name") or "")
        for job in jobs
        for step in job.get("steps") or []
        if step.get("conclusion") in {"failure", "timed_out"}
    }


def _failure_category(jobs: list[dict[str, Any]]) -> tuple[str, str]:
    failed = _failed_step_names(jobs)
    if "Pull-request gate" in failed:
        return "policy_failed", "The scan completed, but the pull-request policy gate rejected the proposed change."
    if {"Scan", "Apply fail-on threshold"} & failed:
        return "scan_failed", "The repository scan failed or reached a configured fail-on threshold."
    return "check_failed", "The required check failed; inspect its GitHub Actions run for the failing step."


def _diagnostic(state: str, message: str, check: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "state": state,
        "required_check": REQUIRED_CHECK_NAME,
        "message": message,
        "check_run_id": check.get("id") if check else None,
        "details_url": str(check.get("details_url") or "") if check else "",
        "conclusion": check.get("conclusion") if check else None,
    }


def _matching_checks(check_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        item for item in check_runs
        if item.get("name") == REQUIRED_CHECK_NAME
        and (not (item.get("app") or {}).get("slug") or (item.get("app") or {}).get("slug") == "github-actions")
    ]


def _conclusion_diagnostic(check: dict[str, Any], jobs: list[dict[str, Any]]) -> dict[str, Any]:
    conclusion = str(check.get("conclusion") or "")
    if conclusion == "success":
        return _diagnostic("passed", "The required check passed.", check)
    if conclusion == "skipped":
        return _diagnostic("skipped_workflow", "GitHub skipped the required check; inspect workflow event filters and job conditions.", check)
    if conclusion in {"failure", "timed_out"}:
        state, message = _failure_category(jobs)
        return _diagnostic(state, message, check)
    if conclusion == "cancelled":
        return _diagnostic("cancelled", "The required check was cancelled; rerun it before merging.", check)
    return _diagnostic("unknown", f"The required check ended with unsupported conclusion '{conclusion or 'empty'}'.", check)


def _published_check_diagnostic(check: dict[str, Any], jobs: list[dict[str, Any]]) -> dict[str, Any]:
    if check.get("status") != "completed":
        return _diagnostic("pending", "The required check has not completed.", check)
    return _conclusion_diagnostic(check, jobs)


def _missing_check_diagnostic(workflow_runs: list[dict[str, Any]]) -> dict[str, Any]:
    workflow = _latest(workflow_runs)
    if workflow and workflow.get("conclusion") == "skipped":
        return _diagnostic("skipped_workflow", "The SecGuard PR workflow was skipped by its event filters or job conditions.")
    if workflow and workflow.get("status") != "completed":
        return _diagnostic("pending", "The SecGuard PR workflow is running but has not published the required check.")
    return _diagnostic(
        "missing_check",
        "No SecGuard PR gate check was found for this commit. Confirm the PR workflow is present, enabled and triggered for the target branch.",
    )


def diagnose_required_check(
    check_runs: list[dict[str, Any]],
    workflow_runs: list[dict[str, Any]],
    jobs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Distinguish an absent check, skipped workflow, scan failure and policy failure."""
    check = _latest(_matching_checks(check_runs))
    if check is None:
        return _missing_check_diagnostic(workflow_runs)
    return _published_check_diagnostic(check, jobs or [])
