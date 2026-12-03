"""Guardrails for CI secret scanning, action pinning and dependency supply chain."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def test_every_external_workflow_action_is_pinned_to_a_full_sha():
    references = []
    for workflow in WORKFLOWS.glob("*.yml"):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.startswith("uses:"):
                continue
            reference = stripped.split(":", 1)[1].split("#", 1)[0].strip()
            if not reference.startswith("./"):
                references.append(reference)
    assert references
    pattern = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}")
    assert all(pattern.fullmatch(reference) for reference in references), references


def test_ci_scans_secrets_and_publishes_a_validated_runtime_sbom():
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert "secret-scan:" in ci
    assert "gitleaks/gitleaks-action@" in ci
    assert "sbom:" in ci
    assert "cyclonedx-py requirements" in ci
    assert "actions/upload-artifact@" in ci
    assert "retention-days: 90" in ci


def test_dependabot_updates_python_and_github_actions_weekly():
    config = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: pip" in config
    assert "package-ecosystem: github-actions" in config
    assert config.count("interval: weekly") == 2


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

def test_each_workflow_declares_permissions():
    workflows = list(WORKFLOWS.glob("*.yml"))
    assert workflows
    assert all("permissions:" in workflow.read_text(encoding="utf-8") for workflow in workflows)


def test_runtime_and_development_dependencies_are_exact_pinned():
    files = (ROOT / "requirements.txt", ROOT / "requirements-dev.txt")
    for path in files:
        entries = [
            line.split("#", 1)[0].strip()
            for line in path.read_text(encoding="utf-8").splitlines()
        ]
        dependencies = [line for line in entries if line and not line.startswith("-")]
        assert dependencies
        assert all("==" in dependency for dependency in dependencies), (path, dependencies)
