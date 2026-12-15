"""Guardrails for CI secret scanning, action pinning and dependency supply chain."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def test_every_external_action_is_pinned_to_a_full_sha():
    references = []
    sources = list(WORKFLOWS.glob("*.yml")) + [ROOT / "action.yml"]
    for source in sources:
        for line in source.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.startswith("uses:"):
                continue
            reference = stripped.split(":", 1)[1].split("#", 1)[0].strip()
            if not reference.startswith("./"):
                references.append(reference)
    assert references
    pattern = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}")
    assert all(pattern.fullmatch(reference) for reference in references), references


def _assert_ci_secret_scanning(ci: str) -> None:
    assert "secret-scan:" in ci
    assert "github.com/zricethezav/gitleaks/v8@v8.30.1" in ci
    assert "--redact --no-banner" in ci
    assert "--report-format json" in ci
    assert "--report-path" in ci
    assert "gitleaks/gitleaks-action@" not in ci


def _assert_ci_sbom(ci: str) -> None:
    assert "sbom:" in ci
    assert "cyclonedx-py requirements" in ci
    assert "actions/upload-artifact@" in ci
    assert "retention-days: 90" in ci


def _assert_ci_dependency_audit(ci: str) -> None:
    assert "dependency-audit:" in ci
    assert "audit_locked_dependencies.py" in ci
    assert "schedule:" in ci


def test_gitleaks_allowlist_is_fingerprint_scoped():
    # These seven findings are deliberate synthetic credentials in detector tests.
    entries = [
        line.strip()
        for line in (ROOT / ".gitleaksignore").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(entries) == 7
    assert all(len(entry.split(":", 3)[0]) == 40 for entry in entries)
    assert all(entry.split(":", 3)[1].startswith("tests/") for entry in entries)
    assert not any("*" in entry for entry in entries)


def test_ci_scans_secrets_and_publishes_a_validated_runtime_sbom():
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    _assert_ci_secret_scanning(ci)
    _assert_ci_sbom(ci)
    _assert_ci_dependency_audit(ci)
    assert "pip install --require-hashes -r requirements-dev.lock" in ci


def test_dependabot_updates_python_and_github_actions_weekly():
    config = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: pip" in config
    assert "package-ecosystem: github-actions" in config
    assert config.count("interval: weekly") == 2


def test_secguard_pr_self_scan_skips_only_bounded_git_history():
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    workflow = (WORKFLOWS / "secguard.yml").read_text(encoding="utf-8")

    assert "skip-history:" in action
    assert 'default: "false"' in action
    assert "SECGUARD_SKIP_HISTORY" in action
    assert action.count("args+=(--no-history)") == 2
    base_scan = action.split("name: Scan the pull request's base", 1)[1].split(
        "name: Pull-request gate", 1
    )[0]
    assert "SECGUARD_SKIP_HISTORY: ${{ inputs.skip-history }}" in base_scan
    assert 'if [ "$SECGUARD_SKIP_HISTORY" = "true" ]; then' in base_scan
    assert "skip-history: ${{ github.event_name == 'pull_request' }}" in workflow
    assert "scheduled/main scans retain history coverage." in workflow


def test_expensive_pr_validation_workflows_cancel_superseded_commits():
    names = (
        "ci.yml",
        "dependency-locks.yml",
        "cli-platform-smoke.yml",
        "mendix-real-repository-compatibility.yml",
        "restore-drill.yml",
    )
    for name in names:
        workflow = (WORKFLOWS / name).read_text(encoding="utf-8")
        assert "concurrency:" in workflow, name
        assert "github.event.pull_request.number || github.ref" in workflow, name
        assert "cancel-in-progress: true" in workflow, name


def test_ci_stale_run_cleanup_is_branch_scoped_and_non_blocking():
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    cleanup = (ROOT / "scripts" / "cancel_stale_pr_runs.py").read_text(encoding="utf-8")

    assert "cancel-stale-pr-runs:" in ci
    assert "timeout-minutes: 2" in ci
    assert "continue-on-error: true" in ci
    assert "PR_HEAD_REF" in ci
    assert "max_cancellations: int = 10" in cleanup
    assert "class CleanupConfig" in cleanup and "class CleanupContext" in cleanup
    assert 'urlencode({"branch": config.head_ref, "per_page": 100})' in cleanup
    assert "max_pages" not in cleanup


def test_security_docs_cover_secret_rotation_and_response():
    secrets = (ROOT / "docs" / "security" / "secrets-management.md").read_text(encoding="utf-8")
    response = (ROOT / "docs" / "security" / "response.md").read_text(encoding="utf-8")
    threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
    assert "SECGUARD_API_TOKEN" in secrets
    assert "SECGUARD_SECRET_KEY" in secrets
    assert "rotate" in secrets.lower()
    assert "revoke" in response.lower()
    assert "SSRF" in threat
    assert "OIDC" in threat


def _job_permissions(source: str, job: str, filename: str) -> dict[str, str]:
    lines = source.splitlines()
    job_line = lines.index(f"  {job}:")
    permission_line = next(
        (index for index in range(job_line + 1, len(lines)) if lines[index] == "    permissions:"),
        None,
    )
    assert permission_line is not None, f"{filename}:{job} has no job-scoped permissions"
    actual = {}
    for line in lines[permission_line + 1:]:
        if not line.strip() or line.startswith("      #"):
            continue
        if not line.startswith("      ") or ":" not in line:
            break
        key, value = line.strip().split(":", 1)
        actual[key] = value.split("#", 1)[0].strip()
    return actual


def test_each_workflow_job_has_explicit_minimal_permissions():
    expected = {
        "ci.yml": {
            "cancel-stale-pr-runs": {"actions": "write", "contents": "read"},
            "test": {"contents": "read"},
            "dependency-audit": {"contents": "read"},
            "secret-scan": {"contents": "read"},
            "sbom": {"contents": "read"},
        },
        "codeql.yml": {"analyze": {"contents": "read", "security-events": "write"}},
        "main_secguard.yml": {
            "build": {"contents": "read"},
            "deploy": {"contents": "read", "id-token": "write"},
        },
        "secguard.yml": {
            "scan": {
                "contents": "read",
                "security-events": "write",
                "pull-requests": "write",
                "id-token": "write",
            }
        },
        "dependency-locks.yml": {"compile": {"contents": "read"}},
        "release-sbom.yml": {"release-sbom": {"contents": "write"}},
        "restore-drill.yml": {"postgres-restore-drill": {"contents": "read"}},
        "post-restore-smoke.yml": {"post-restore-smoke": {"contents": "read", "actions": "read"}},
    }
    for filename, jobs in expected.items():
        source = (WORKFLOWS / filename).read_text(encoding="utf-8")
        for job, permissions in jobs.items():
            assert _job_permissions(source, job, filename) == permissions
        if filename != "codeql.yml":
            lines = source.splitlines()
            assert "permissions:" in lines
            assert lines[lines.index("permissions:") + 1] == "  contents: read"


def test_release_pipeline_publishes_provenance_bound_cyclonedx_sbom():
    release = (WORKFLOWS / "release-sbom.yml").read_text(encoding="utf-8")
    assert "types: [published]" in release
    assert "CycloneDX" in release
    assert "secguard:release-tag" in release
    assert "secguard:source-commit" in release
    assert "pip install --require-hashes -r requirements-dev.lock" in release
    assert 'export RELEASE_COMMIT="$(git rev-parse HEAD)"' in release
    assert 'gh release upload "$RELEASE_TAG"' in release
    assert "retention-days: 90" in release


def test_dependency_lock_pipeline_compiles_hashes_and_installs_strictly():
    lock_workflow = (WORKFLOWS / "dependency-locks.yml").read_text(encoding="utf-8")
    assert "pip-tools==7.5.2" in lock_workflow
    assert lock_workflow.count("--generate-hashes") == 2
    assert "pip install --require-hashes -r requirements.lock -r requirements-dev.lock" in lock_workflow

def test_pip_audit_tool_is_pinned_and_hash_locked():
    development = (ROOT / "requirements-dev.in").read_text(encoding="utf-8")
    lock = (ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    assert "pip-audit==2.10.1" in development
    assert "pip-audit==2.10.1" in lock


def test_dependency_cve_gate_audits_both_locks_and_fails_closed():
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    audit = (ROOT / "scripts" / "audit_locked_dependencies.py").read_text(encoding="utf-8")
    assert "requirements.lock" in ci and "requirements-dev.lock" in ci
    assert "--require-hashes" in audit
    assert "--disable-pip" in audit
    assert "--no-deps" in audit
    assert "--vulnerability-service=pypi" in audit


def test_dependency_cve_gate_has_expiring_exceptions_and_scheduled_artifact():
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    exceptions = json.loads(
        (ROOT / ".security" / "dependency-audit-exceptions.json").read_text(encoding="utf-8")
    )
    assert "dependency-audit-exceptions.json" in ci
    assert "retention-days: 90" in ci
    assert "schedule:" in ci
    assert exceptions == {"schema_version": 1, "exceptions": []}



def _assert_exact_pins(path: Path) -> None:
    dependencies = [
        line.split("#", 1)[0].strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("-")
    ]
    assert dependencies
    assert all("==" in dependency for dependency in dependencies), (path, dependencies)


def _assert_hash_lock(path: Path) -> None:
    content = path.read_text(encoding="utf-8")
    assert "--hash=sha256:" in content, path
    assert re.search(r"(?m)^[A-Za-z0-9_.-]+==[0-9]", content)


def test_runtime_and_development_dependencies_are_exact_pinned():
    for manifest in (ROOT / "requirements.in", ROOT / "requirements-dev.in"):
        _assert_exact_pins(manifest)
    for lock in (ROOT / "requirements.lock", ROOT / "requirements-dev.lock"):
        _assert_hash_lock(lock)
    assert (ROOT / "requirements.txt").read_text(encoding="utf-8").strip() == "--require-hashes\n-r requirements.lock"
    assert (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").strip() == "--require-hashes\n-r requirements-dev.lock"


def test_release_sbom_runs_only_for_published_releases_or_manual_dispatch():
    release = (WORKFLOWS / "release-sbom.yml").read_text(encoding="utf-8")
    triggers = release.split("permissions:", 1)[0]
    assert "release:" in triggers and "types: [published]" in triggers
    assert "workflow_dispatch:" in triggers
    assert "push:" not in triggers
    assert "Require reproducible lockfiles in the selected release" in release
    assert "requirements-dev.lock" in release
    assert "gh release view --json tagName" in release


def _assert_idempotent_release_publish(release: str) -> None:
    publish = release.split("- name: Publish a new supported release when the source release is immutable", 1)[1].split("\n      - name:", 1)[0]
    assert "Reusing the already-published supported release" in publish
    assert "A concurrent run created the supported release" in publish
    upload = release.split("- name: Upload SBOM to the GitHub release", 1)[1].split("\n      - name:", 1)[0]
    assert "if: steps.lockfiles.outputs.supported == 'true'" in upload
    assert "--clobber" in upload


def test_release_sbom_uses_exact_source_tag_and_immutable_release_fallback():
    release = (WORKFLOWS / "release-sbom.yml").read_text(encoding="utf-8")
    assert 'git checkout --detach "refs/tags/$SOURCE_TAG"' in release
    assert 'test "$(git describe --tags --exact-match HEAD)" = "$SOURCE_TAG"' in release
    assert "create_release=true" in release
    assert 'gh release create "$RELEASE_TAG"' in release
    assert "GH_TOKEN: ${{ github.token }}" in release
    assert "contents: write" in release
    assert "SECGUARD_RELEASE_TOKEN" not in release
    _assert_idempotent_release_publish(release)


def test_azure_deployment_discovers_managed_identity_and_key_vault():
    deploy = (WORKFLOWS / "main_secguard.yml").read_text(encoding="utf-8")
    assert "az webapp list --query" in deploy
    assert "az webapp identity show" in deploy
    assert "--query principalId --output tsv" in deploy
    assert "No Key Vault is visible" in deploy
    assert "az keyvault list" in deploy


def test_azure_deployment_requires_secret_settings_to_use_key_vault():
    deploy = (WORKFLOWS / "main_secguard.yml").read_text(encoding="utf-8")
    assert "secguard-plain-settings.txt" in deploy
    assert 'startswith("@Microsoft.KeyVault(")' in deploy


def test_azure_deployment_requires_resolved_key_vault_references():
    deploy = (WORKFLOWS / "main_secguard.yml").read_text(encoding="utf-8")
    assert "config/configreferences/appsettings?api-version=2025-03-01" in deploy
    assert 'get("status") != "Resolved"' in deploy


def test_legacy_release_sbom_artifact_upload_is_guarded():
    release = (WORKFLOWS / "release-sbom.yml").read_text(encoding="utf-8")
    step = release.split("- name: Retain SBOM as a workflow artifact", 1)[1].split("\n      - ", 1)[0]
    assert "if: steps.lockfiles.outputs.supported == 'true'" in step

def test_release_sbom_verifies_immutable_asset_before_upload():
    release = (WORKFLOWS / "release-sbom.yml").read_text(encoding="utf-8")
    upload = release.split("- name: Upload SBOM to the GitHub release", 1)[1].split("\n      - name:", 1)[0]
    assert "local_digest=" in upload
    assert "existing_digest=" in upload
    assert "immutable=" in upload
    assert "already contains the exact generated SBOM" in upload
    assert "cannot be modified" in upload

def test_azure_deployment_checks_live_production_readiness():
    deploy = (WORKFLOWS / "main_secguard.yml").read_text(encoding="utf-8")
    assert "Verify production health and Postgres readiness" in deploy
    assert "/api/health/ready" in deploy
    assert 'payload.get("status") != "ready"' in deploy
    assert 'get("storage") != "ok"' in deploy

def test_flask_authenticated_routes_bypass_app_service_easy_auth():
    deploy = (WORKFLOWS / "main_secguard.yml").read_text(encoding="utf-8")
    assert "config/authsettingsV2?api-version=2022-03-01" in deploy
    for path in (
        "/api/health",
        "/api/health/ready",
        "/auth/github/login",
        "/auth/github/callback",
        "/api/discover",
        "/api/mendix/analyze",
        "/api/outsystems/analyze",
        "/api/repository/scans",
        "/api/privacy/deletions/export",
    ):
        assert f'"{path}"' in deploy
    assert "excludedPaths" in deploy
    assert "one-time state and PKCE" in deploy
    assert "require_scope(SCAN)" in deploy
    assert "require_api_token" in deploy



def _assert_restore_workflow_triggers(restore: str) -> None:
    triggers = restore.split("permissions:", 1)[0]
    push = triggers.split("  push:", 1)[1]
    assert "workflow_dispatch:" in triggers
    assert "branches:" in push
    assert "'restore-drill/**'" in push
    assert ".github/restore-drill/trigger.txt" in push
    assert "main" not in push


def _assert_restore_trigger_shell_syntax(restore: str) -> None:
    assert 'if [[ "$EVENT_NAME" == "push" ]]; then' in restore
    assert "\n          PY\n          else\n" in restore
    assert "else:" not in restore


def _assert_push_restore_defaults(restore: str) -> None:
    assert "BACKUP_BLOB: ${{ inputs.backup_blob }}" in restore
    assert "MANIFEST_BLOB: ${{ inputs.manifest_blob }}" in restore
    assert "PRIVACY_REGISTER_BLOB: ${{ inputs.privacy_register_blob }}" in restore
    assert "PRIVACY_MANIFEST_BLOB: ${{ inputs.privacy_manifest_blob }}" in restore
    assert "Resolve backup and privacy inputs" in restore
    assert "Backup manifest must match the encrypted backup timestamp." in restore
    assert "Privacy manifest must match the encrypted register timestamp." in restore
    assert restore.count("if: env.PRIVACY_REGISTER_BLOB != ''") == 4
    _assert_restore_trigger_shell_syntax(restore)


def _assert_restore_target_isolated(restore: str) -> None:
    assert "secguard_restore_test" in restore
    assert "Refusing restore: target database contains" in restore


def test_real_encrypted_restore_supports_manual_and_restricted_push_triggers():
    restore = (WORKFLOWS / "restore-encrypted-neon-backup.yml").read_text(encoding="utf-8")
    _assert_restore_workflow_triggers(restore)
    _assert_push_restore_defaults(restore)
    _assert_restore_target_isolated(restore)


def _assert_latest_restore_target(restore: str) -> None:
    assert "restore_database_name:" in restore
    assert "secguard_restore_test_latest" in restore
    assert "CREATE DATABASE" in restore
    assert "SECGUARD_RESTORE_TARGET_URL" in restore


def _assert_restore_objective_gates(restore: str) -> None:
    assert '"rpo_target_hours": 24' in restore
    assert '"rto_target_hours": 4' in restore
    assert "Recovery point objective exceeded 24 hours." in restore
    assert "Recovery time objective exceeded 4 hours." in restore


def _assert_restored_application_smoke_test(restore: str) -> None:
    assert "Smoke test restored application readiness and stored records" in restore
    assert "api/health/ready" in restore
    assert "load_findings(application_id)" in restore


def test_real_restore_uses_latest_daily_backup_and_isolated_target_database():
    restore = (WORKFLOWS / "restore-encrypted-neon-backup.yml").read_text(encoding="utf-8")
    _assert_latest_restore_target(restore)
    _assert_restore_objective_gates(restore)
    _assert_restored_application_smoke_test(restore)


def _assert_post_restore_workflow_trigger(workflow: str) -> None:
    triggers = workflow.split("permissions:", 1)[0]
    assert "workflow_run:" in triggers
    assert "Restore encrypted Neon backup to isolated recovery database" in triggers
    assert "types: [completed]" in triggers


def _assert_post_restore_workflow_isolation(workflow: str) -> None:
    assert "github.event.workflow_run.conclusion == 'success'" in workflow
    assert "github.event.workflow_run.head_repository.full_name == github.repository" in workflow
    assert "startsWith(github.event.workflow_run.head_branch, 'restore-drill/')" in workflow
    assert "SECGUARD_RESTORE_POSTGRES_URL" in workflow
    assert "SECGUARD_PRIVACY_EXPORT_API_TOKEN" in workflow
    assert "secguard_restore_test" in workflow


def _assert_post_restore_workflow_outputs(workflow: str) -> None:
    assert "/auth/github/login" in workflow
    assert "/api/discover" in workflow
    assert "/report.pdf" in workflow
    assert "interactive_oauth_callback" in workflow
    assert "retention-days: 90" in workflow
    assert "set +x" in workflow
    assert "rm -rf" in workflow


def test_post_restore_smoke_is_scoped_to_successful_isolated_restore():
    workflow = (WORKFLOWS / "post-restore-smoke.yml").read_text(encoding="utf-8")
    _assert_post_restore_workflow_trigger(workflow)
    _assert_post_restore_workflow_isolation(workflow)
    _assert_post_restore_workflow_outputs(workflow)
