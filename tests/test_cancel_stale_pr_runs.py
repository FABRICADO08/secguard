"""Tests for the narrowly-scoped stale pull-request workflow cleanup."""

from scripts.cancel_stale_pr_runs import CleanupConfig, cancel_stale_pr_runs


def _run(run_id, pull_number, head_sha, status="queued", event="pull_request"):
    return {
        "id": run_id,
        "event": event,
        "status": status,
        "head_sha": head_sha,
        "pull_requests": [{
            "number": pull_number,
            "head": {"sha": head_sha},
        }],
    }


def test_cancels_only_active_older_runs_for_the_same_pull_request():
    calls = []
    payload = {
        "workflow_runs": [
            _run(101, 421, "old-sha"),
            _run(102, 421, "current-sha"),
            _run(103, 420, "old-sha"),
            _run(104, 421, "finished-sha", "completed"),
            _run(105, 421, "main-sha", event="push"),
        ]
    }

    def request_json(method, url, token):
        calls.append((method, url, token))
        return payload if method == "GET" else {"status": 202}

    cancelled = cancel_stale_pr_runs(
        CleanupConfig("FABRICADO08/secguard", 421, "current-sha", "phase5/ux", "test-token"),
        request_json=request_json,
    )

    assert cancelled == [101]
    assert calls == [
        ("GET", "https://api.github.com/repos/FABRICADO08/secguard/actions/runs?branch=phase5%2Fux&per_page=100", "test-token"),
        ("POST", "https://api.github.com/repos/FABRICADO08/secguard/actions/runs/101/cancel", "test-token"),
    ]


def test_keeps_run_when_pull_request_payload_identifies_current_head():
    calls = []

    def request_json(method, url, token):
        calls.append(method)
        return {
            "workflow_runs": [{
                "id": 201,
                "event": "pull_request",
                "status": "queued",
                "head_sha": "merge-ref-sha",
                "pull_requests": [{
                    "number": 421,
                    "head": {"sha": "current-sha"},
                }],
            }]
        } if method == "GET" else {"status": 202}

    cancelled = cancel_stale_pr_runs(
        CleanupConfig("FABRICADO08/secguard", 421, "current-sha", "phase5/ux", "test-token"),
        request_json=request_json,
    )

    assert cancelled == []
    assert calls == ["GET"]


def test_lists_only_the_current_branch_and_caps_cancellations():
    calls = []
    payload = {
        "workflow_runs": [
            _run(index, 421, f"old-sha-{index}")
            for index in range(1, 15)
        ]
    }

    def request_json(method, url, token):
        calls.append((method, url, token))
        return payload if method == "GET" else {"status": 202}

    cancelled = cancel_stale_pr_runs(
        CleanupConfig("FABRICADO08/secguard", 421, "current-sha", "phase5/ux", "test-token"),
        request_json=request_json,
        max_cancellations=3,
    )

    assert cancelled == [1, 2, 3]
    assert len(calls) == 4
    assert calls[0][1].endswith("?branch=phase5%2Fux&per_page=100")


def test_refuses_to_cancel_runs_without_scoped_identifiers():
    import pytest

    with pytest.raises(ValueError):
        cancel_stale_pr_runs(CleanupConfig("", 421, "current-sha", "phase5/ux", "test-token"))


def test_skips_cleanup_when_actions_api_denies_run_listing():
    calls = []

    def request_json(method, url, token):
        calls.append(method)
        return {"workflow_runs": [], "status": 403, "_cleanup_skipped": True}

    cancelled = cancel_stale_pr_runs(
        CleanupConfig("FABRICADO08/secguard", 424, "current-sha", "phase5/ux", "test-token"),
        request_json=request_json,
    )

    assert cancelled == []
    assert calls == ["GET"]


def test_does_not_report_a_run_cancelled_when_api_rejects_cancel_request():
    calls = []

    def request_json(method, url, token):
        calls.append(method)
        if method == "GET":
            return {"workflow_runs": [_run(501, 424, "old-sha")]}
        return {"status": 403, "_cleanup_skipped": True}

    cancelled = cancel_stale_pr_runs(
        CleanupConfig("FABRICADO08/secguard", 424, "current-sha", "phase5/ux", "test-token"),
        request_json=request_json,
    )

    assert cancelled == []
    assert calls == ["GET", "POST"]
