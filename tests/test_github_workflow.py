"""Contract tests for the workflow installed into registered applications."""

from backend.security.github_workflow import WORKFLOW_TEMPLATE


def _assert_scheduled_and_manual_triggers():
    assert 'cron: "0 6 * * *"' in WORKFLOW_TEMPLATE
    assert "workflow_dispatch:" in WORKFLOW_TEMPLATE


def _assert_oidc_upload_and_main_checkout():
    assert "id-token: write" in WORKFLOW_TEMPLATE
    assert "server-url:" in WORKFLOW_TEMPLATE
    assert "FABRICADO08/secguard@main" in WORKFLOW_TEMPLATE
    assert "ref: main" in WORKFLOW_TEMPLATE


def _assert_pull_request_and_push_scans_are_disabled():
    assert "GITHUB_SHA=" not in WORKFLOW_TEMPLATE
    assert "GITHUB_REF=" not in WORKFLOW_TEMPLATE
    assert "pull_request:" not in WORKFLOW_TEMPLATE
    assert "push:" not in WORKFLOW_TEMPLATE


def _assert_workflow_status_reports_all_required_capabilities():
    from backend.security.github_workflow import _status

    status = _status(WORKFLOW_TEMPLATE)
    assert status["daily_schedule"] is True
    assert status["manual_dispatch"] is True
    assert status["oidc_upload"] is True
    assert status["main_checkout"] is True


def test_installed_workflow_scans_main_on_schedule_and_manual_dispatch_only():
    _assert_scheduled_and_manual_triggers()
    _assert_oidc_upload_and_main_checkout()
    _assert_pull_request_and_push_scans_are_disabled()
    _assert_workflow_status_reports_all_required_capabilities()


def test_workflow_status_requires_dashboard_upload_and_main_checkout():
    from backend.security.github_workflow import _status

    incomplete = "on:\\n  workflow_dispatch:\\npermissions:\\n  contents: read\\n"
    status = _status(incomplete)
    assert status["oidc_upload"] is False
    assert status["main_checkout"] is False
