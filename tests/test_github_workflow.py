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


def _assert_scheduled_manual_and_default_branch_push_triggers():
    assert 'cron: "0 6 * * *"' in WORKFLOW_TEMPLATE
    assert "workflow_dispatch:" in WORKFLOW_TEMPLATE
    assert "push:\n" in WORKFLOW_TEMPLATE
    assert "branches: [main]" not in WORKFLOW_TEMPLATE
    assert "cancel-in-progress: true" in WORKFLOW_TEMPLATE


def _assert_oidc_upload_and_main_checkout():
    assert "id-token: write" in WORKFLOW_TEMPLATE
    assert "server-url:" in WORKFLOW_TEMPLATE
    assert "vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net'" in WORKFLOW_TEMPLATE
    assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in WORKFLOW_TEMPLATE
    assert f"actions/checkout@{CHECKOUT_ACTION_SHA}" in WORKFLOW_TEMPLATE
    assert "ref: ${{ github.ref }}" in WORKFLOW_TEMPLATE


def _assert_template_does_not_embed_branch_metadata():
    assert "GITHUB_SHA=" not in WORKFLOW_TEMPLATE
    assert "GITHUB_REF=" not in WORKFLOW_TEMPLATE
    assert "pull_request:" not in WORKFLOW_TEMPLATE
    assert "branches: [main]" not in WORKFLOW_TEMPLATE
    assert "branches: [main, master]" not in WORKFLOW_TEMPLATE


def _assert_action_uses_repository_default_branch():
    from pathlib import Path

    action = Path("action.yml").read_text(encoding="utf-8")
    assert "github.event.repository.default_branch" in action
    assert "github.event_name == 'schedule'" in action
    assert "format('refs/heads/{0}', github.event.repository.default_branch)" in action
    assert "github.event_name != 'pull_request' && (github.event_name == 'schedule' ||" in action
    assert "github.ref != 'refs/heads/main'" not in action


def _assert_non_default_branch_uploads_are_server_gated():
    _assert_template_does_not_embed_branch_metadata()
    _assert_action_uses_repository_default_branch()


def _assert_workflow_trigger_status(status):
    assert status["daily_schedule"] is True
    assert status["manual_dispatch"] is True
    assert status["push_default_branch"] is True
    assert status["default_branch_checkout"] is True


def _assert_workflow_security_status(status):
    assert status["oidc_upload"] is True
    assert status["cancel_previous_runs"] is True
    assert status["submodules"] is True
    assert status["timeout_minutes"] == 60
    assert status["immutable_actions"] is True


def _assert_workflow_status_reports_all_required_capabilities():
    from backend.security.github_workflow import _status

    status = _status(WORKFLOW_TEMPLATE)
    _assert_workflow_trigger_status(status)
    _assert_workflow_security_status(status)
    assert status["main_checkout"] is True
    assert status["push_main"] is True


def test_installed_workflow_scans_main_on_schedule_manual_and_push():
    _assert_scheduled_manual_and_default_branch_push_triggers()
    _assert_oidc_upload_and_main_checkout()
    _assert_non_default_branch_uploads_are_server_gated()
    _assert_workflow_status_reports_all_required_capabilities()


def test_workflow_status_requires_dashboard_upload_and_main_checkout():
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
        "  - uses: FABRICADO08/secguard@063bb704ee2ad683f3a19f6393e470501fb598c7\n"
        "  - uses: customer/custom-action@v3\n"
        "  server-url: ${{ vars.SECGUARD_URL }}\n  # Customer-owned settings remain byte-for-byte unchanged\n"
    )

    updated = _pin_default_action_references(custom)

    assert f"actions/checkout@{CHECKOUT_ACTION_SHA} # v4.2.2" in updated
    assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in updated
    assert "customer/custom-action@v3" in updated
    assert "vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net'" in updated
    assert "# Customer-owned settings remain byte-for-byte unchanged" in updated


def test_previous_published_action_pins_are_migrated_to_current_release():
    old_pins = (
        "063bb704ee2ad683f3a19f6393e470501fb598c7",
        "c017a832413f08279bc8c019003b25b67393985b",
        "42b41922c77c4652be47528f30f0d805bb9c7777",
        "36e5fcc221820517a488e8f4cc25c28c27919077",
        "a5ef21c4236285de57b1f6543899f1bd45d63371",
        "ebef263c0cd57e5cf342e3c124f8facade01caaa",
        "eff9f388e02624ad65529e12b624d9f72fdb615c",
        "052110c15f8c5142eb75764e04d25aabf4644981",
        "5586b3ff7ab8c69edcc3a5619974021fb3229b26",
    )
    for old_pin in old_pins:
        workflow = "\n".join(
            ("steps:", f"  - uses: FABRICADO08/secguard@{old_pin}")
        )
        updated = _pin_default_action_references(workflow)
        assert f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in updated


def test_ensure_workflow_pins_existing_defaults_without_overwriting_customizations():
    original = WORKFLOW_TEMPLATE.replace(
        f"actions/checkout@{CHECKOUT_ACTION_SHA} # v4.2.2",
        "actions/checkout@v4",
    ).replace(
        f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}",
        "FABRICADO08/secguard@063bb704ee2ad683f3a19f6393e470501fb598c7",
    ).replace(
        "vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net'",
        "vars.SECGUARD_URL",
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
    assert "vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net'" in updated_content
    assert "keep this repository-specific comment" in updated_content

def test_manual_scan_preflight_reports_current_action_and_required_capabilities():
    from backend.security.github_workflow import _status, manual_scan_issues

    status = _status(WORKFLOW_TEMPLATE)

    assert status["secguard_action_sha"] == SECGUARD_ACTION_SHA
    assert status["secguard_action_current"] is True
    assert manual_scan_issues(status) == []


def test_manual_scan_preflight_rejects_old_action_pin_and_missing_capabilities():
    from backend.security.github_workflow import _status, manual_scan_issues

    stale = WORKFLOW_TEMPLATE.replace(
        f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}",
        "FABRICADO08/secguard@42b41922c77c4652be47528f30f0d805bb9c7777",
    ).replace("  workflow_dispatch:", "")
    status = _status(stale)
    issues = manual_scan_issues(status)

    assert status["secguard_action_current"] is False
    assert "workflow_dispatch trigger is missing" in issues
    assert "SecGuard action pin is not the current validated release" in issues


def test_composite_action_scans_git_history_by_default_and_marks_opt_out():
    from pathlib import Path

    action = Path("action.yml").read_text(encoding="utf-8")
    assert 'skip-history:' in action
    assert 'default: "false"' in action[action.index("skip-history:"):]
    assert 'args+=(--history)' in action
    assert 'args+=(--no-history)' in action


def test_versioned_scan_coverage_matrix_lists_supported_application_types():
    from pathlib import Path

    matrix = Path("docs/scan-coverage-matrix.md").read_text(encoding="utf-8")
    assert "`secguard.coverage-matrix/1.0`" in matrix
    for platform in ("Web application / URL", "GitHub repository / source application", "Mendix", "OutSystems", "Hybrid application"):
        assert platform in matrix
    assert "partial" in matrix and "unsupported" in matrix and "failed" in matrix
