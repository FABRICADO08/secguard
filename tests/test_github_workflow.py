"""Contract tests for the workflow installed into registered applications."""

from backend.security.github_workflow import WORKFLOW_TEMPLATE


def test_installed_workflow_scans_main_on_schedule_and_manual_dispatch_only():
    assert 'cron: "0 6 * * *"' in WORKFLOW_TEMPLATE
    assert "workflow_dispatch:" in WORKFLOW_TEMPLATE
    assert "ref: main" in WORKFLOW_TEMPLATE
    assert "git rev-parse HEAD" in WORKFLOW_TEMPLATE
    assert "GITHUB_REF=refs/heads/main" in WORKFLOW_TEMPLATE
    assert "pull_request:" not in WORKFLOW_TEMPLATE
    assert "push:" not in WORKFLOW_TEMPLATE
