"""Contract tests for the workflow installed into registered applications."""

import base64
from types import SimpleNamespace

from backend.security.github_workflow import (
    CHECKOUT_ACTION_SHA,
    SECGUARD_ACTION_SHA,
    WORKFLOW_TEMPLATE,
    _pin_default_action_references,
    ensure_workflow,
)


def _assert_scheduled_and_manual_triggers():
    assert 'cron: "0 6 * * *"' in WORKFLOW_TEMPLATE
    assert "workflow_dispatch:" in WORKFLOW_TEMPLATE
    assert "timeout-minutes: 60" in WORKFLOW_TEMPLATE
    assert "cancel-in-progress: true" in WORKFLOW_TEMPLATE
    assert "github.event.repository.default_branch" in WORKFLOW_TEMPLATE
    assert "if: github.ref == format" in WORKFLOW_TEMPLATE


def _assert_oidc_upload_and_default_branch_checkout():
    assert "id-token: write" in WORKFLOW_TEMPLATE
    assert "server-url:" in WORKFLOW_TEMPLATE
    assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in WORKFLOW_TEMPLATE
    assert f"actions/checkout@{CHECKOUT_ACTION_SHA}" in WORKFLOW_TEMPLATE
    assert "ref: ${{ github.event.repository.default_branch }}" in WORKFLOW_TEMPLATE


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
    assert status["default_branch_checkout"] is True
    assert status["main_checkout"] is False
    assert status["immutable_actions"] is True


def test_installed_workflow_scans_default_branch_on_schedule_and_manual_dispatch_only():
    _assert_scheduled_and_manual_triggers()
    _assert_oidc_upload_and_default_branch_checkout()
    _assert_pull_request_and_push_scans_are_disabled()
    _assert_workflow_status_reports_all_required_capabilities()


def test_workflow_status_requires_dashboard_upload_and_default_branch_checkout():
    from backend.security.github_workflow import _status

    incomplete = "on:\\n  workflow_dispatch:\\npermissions:\\n  contents: read\\n"
    status = _status(incomplete)
    assert status["oidc_upload"] is False
    assert status["main_checkout"] is False
    assert status["default_branch_checkout"] is False


def test_action_reference_migration_changes_only_generated_default_refs():
    custom = (
        "name: Customer workflow\n"
        "steps:\n"
        "  - uses: actions/checkout@v4\n"
        "  - uses: FABRICADO08/secguard@main\n"
        "  - uses: customer/custom-action@v3\n"
        "  # Customer-owned settings remain byte-for-byte unchanged\n"
    )

    updated = _pin_default_action_references(custom)

    assert f"actions/checkout@{CHECKOUT_ACTION_SHA} # v4.2.2" in updated
    assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in updated
    assert "customer/custom-action@v3" in updated
    assert "# Customer-owned settings remain byte-for-byte unchanged" in updated


def test_ensure_workflow_pins_existing_defaults_without_overwriting_customizations():
    original = WORKFLOW_TEMPLATE.replace(
        f"actions/checkout@{CHECKOUT_ACTION_SHA} # v4.2.2",
        "actions/checkout@v4",
    ).replace(
        f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}",
        "FABRICADO08/secguard@main",
    )
    original += "      # keep this repository-specific comment\n"

    class Response:
        status_code = 200

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    class GitHub:
        def __init__(self):
            self.updated = None

        def _api(self, method, path, token, json=None):
            if method == "GET":
                return Response(
                    {
                        "sha": "workflow-file-sha",
                        "content": base64.b64encode(original.encode()).decode(),
                    }
                )
            self.updated = json
            return Response({})

    github = GitHub()
    status = ensure_workflow(
        github,
        SimpleNamespace(token="test-token"),
        {"name": "octo/demo", "default_branch": "main"},
    )

    assert status["workflow_updated"] is True
    assert github.updated["sha"] == "workflow-file-sha"
    updated_content = base64.b64decode(github.updated["content"]).decode()
    assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in updated_content
    assert f"actions/checkout@{CHECKOUT_ACTION_SHA}" in updated_content
    assert "keep this repository-specific comment" in updated_content
    assert "ref: ${{ github.event.repository.default_branch }}" in updated_content


def test_existing_generated_main_checkout_is_migrated_to_repository_default_branch():
    old = WORKFLOW_TEMPLATE.replace(
        "ref: ${{ github.event.repository.default_branch }}",
        "ref: main",
    )
    migrated = _pin_default_action_references(old)
    assert "ref: ${{ github.event.repository.default_branch }}" in migrated
    from backend.security.github_workflow import _status
    assert _status(migrated)["default_branch_checkout"] is True
