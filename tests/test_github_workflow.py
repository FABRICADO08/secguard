"""Contract tests for the workflow installed into registered applications."""

from backend.security.github_workflow import WORKFLOW_TEMPLATE


def test_installed_workflow_scans_main_on_schedule_and_manual_dispatch_only():
    assert 'cron: "0 6 * * *"' in WORKFLOW_TEMPLATE
    assert "workflow_dispatch:" in WORKFLOW_TEMPLATE
    assert "id-token: write" in WORKFLOW_TEMPLATE
    assert "server-url:" in WORKFLOW_TEMPLATE
    assert "FABRICADO08/secguard@main" in WORKFLOW_TEMPLATE
    assert "ref: main" in WORKFLOW_TEMPLATE
    assert "GITHUB_SHA=" not in WORKFLOW_TEMPLATE
    assert "GITHUB_REF=" not in WORKFLOW_TEMPLATE
    assert "pull_request:" not in WORKFLOW_TEMPLATE
    assert "push:" not in WORKFLOW_TEMPLATE


def test_workflow_status_requires_dashboard_upload_and_main_checkout():
    from backend.security.github_workflow import _status

    status = _status(WORKFLOW_TEMPLATE)
    assert status["daily_schedule"] is True
    assert status["manual_dispatch"] is True
    assert status["oidc_upload"] is True
    assert status["main_checkout"] is True

    incomplete = "on:\\n  workflow_dispatch:\\npermissions:\\n  contents: read\\n"
    status = _status(incomplete)
    assert status["oidc_upload"] is False
    assert status["main_checkout"] is False
