"""Required-check diagnostics distinguish skipped, missing, scan and policy outcomes."""

from pathlib import Path

from types import SimpleNamespace

from backend.security import github_auth
from backend.security.github_checks import REQUIRED_CHECK_NAME, diagnose_required_check


def _check(conclusion="success", status="completed"):
    return {
        "id": 17,
        "name": REQUIRED_CHECK_NAME,
        "status": status,
        "conclusion": conclusion,
        "app": {"slug": "github-actions"},
        "details_url": "https://github.com/acme/api/actions/runs/42/job/17",
        "started_at": "2026-12-10T08:00:00Z",
    }


def test_required_check_success_is_passed():
    result = diagnose_required_check([_check()], [])
    assert result["state"] == "passed"


def test_required_check_without_a_run_is_missing():
    result = diagnose_required_check([], [])
    assert result["state"] == "missing_check"


def test_skipped_check_is_not_reported_as_success():
    result = diagnose_required_check([_check("skipped")], [])
    assert result["state"] == "skipped_workflow"


def test_skipped_workflow_without_a_published_job_is_distinguished_from_missing():
    result = diagnose_required_check(
        [],
        [{"status": "completed", "conclusion": "skipped", "created_at": "2026-12-10T08:00:00Z"}],
    )
    assert result["state"] == "skipped_workflow"


def test_running_check_is_pending():
    result = diagnose_required_check([_check(status="in_progress")], [])
    assert result["state"] == "pending"


def test_scan_failure_is_distinguished_from_policy_failure():
    failed = _check("failure")
    scan = diagnose_required_check(
        [failed],
        [],
        [{"name": "SecGuard PR gate", "steps": [{"name": "Scan", "conclusion": "failure"}]}],
    )
    policy = diagnose_required_check(
        [failed],
        [],
        [{"name": "SecGuard PR gate", "steps": [{"name": "Pull-request gate", "conclusion": "failure"}]}],
    )
    assert scan["state"] == "scan_failed"
    assert policy["state"] == "policy_failed"


def test_cancelled_check_requires_a_new_run():
    result = diagnose_required_check([_check("cancelled")], [])
    assert result["state"] == "cancelled"


def test_check_from_another_app_is_not_mistaken_for_secguard():
    other = {**_check(), "app": {"slug": "third-party"}}
    result = diagnose_required_check([other], [])
    assert result["state"] == "missing_check"



def test_pr_workflow_template_matches_documented_check_and_least_privilege():
    root = Path(__file__).resolve().parents[1]
    template = (root / "integrations" / "github" / "secguard-pr.yml").read_text(encoding="utf-8")
    action = (root / "action.yml").read_text(encoding="utf-8")

    assert "pull_request:" in template
    assert "name: SecGuard PR gate" in template
    assert "contents: read" in template
    assert "pull-requests: write" in template
    assert "security-events: write" in template
    assert "id-token: write" not in template
    assert "pull_request_target" not in template
    assert "head.repo.full_name == github.repository" in action



def test_github_api_diagnostic_fetches_job_steps_to_identify_policy_failure(monkeypatch):
    calls = []

    class Response:
        status_code = 200

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

        def raise_for_status(self):
            return None

    def fake_api(method, path, token, **kwargs):
        calls.append(path)
        if path.endswith("/check-runs"):
            return Response({"check_runs": [_check("failure")]})
        if path.endswith("/actions/runs/42/jobs"):
            return Response({"jobs": [{
                "name": "SecGuard PR gate",
                "steps": [{"name": "Pull-request gate", "conclusion": "failure"}],
            }]})
        raise AssertionError(f"Unexpected GitHub API path: {path}")

    monkeypatch.setattr(github_auth, "_api", fake_api)
    result = github_auth.required_check_status(
        SimpleNamespace(token="test-token"),
        {"name": "acme/api"},
        "a" * 40,
    )

    assert result["state"] == "policy_failed"
    assert any(path.endswith("/commits/" + "a" * 40 + "/check-runs") for path in calls)
    assert calls[-1].endswith("/actions/runs/42/jobs")
