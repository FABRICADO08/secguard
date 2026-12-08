"""Documentation links and the published rule catalogue stay aligned with the code."""

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def _markdown_links(path: Path):
    content = path.read_text(encoding="utf-8")
    content = re.sub(r"(?ms)^(?:```|~~~)[^\n]*\n.*?^(?:```|~~~)\s*$", "", content)
    return re.findall(r"\[[^\]]+\]\(([^)]+)\)", content)


def test_documentation_internal_links_resolve():
    failures = []
    for markdown in sorted(DOCS.rglob("*.md")):
        for raw_target in _markdown_links(markdown):
            target = raw_target.strip().split()[0].strip("<>")
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or target.startswith("#"):
                continue
            relative = unquote(parsed.path)
            if not relative:
                continue
            destination = (markdown.parent / relative).resolve()
            if not destination.exists():
                failures.append(f"{markdown.relative_to(ROOT)} -> {target}")
    assert not failures, "Broken documentation links:\n" + "\n".join(failures)


def test_rule_catalogue_documentation_uses_the_live_registry(client):
    document = (DOCS / "rule-catalogue.md").read_text(encoding="utf-8")
    response = client.get("/api/rules")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["success"] is True
    assert "GET /api/rules" in document
    assert {"Generic", "Mendix", "OutSystems", "Repository"} <= {
        rule["platform"] for rule in payload["rules"]
    }
    active_ids = {rule["id"] for rule in payload["rules"]}
    assert {"MXSEC-101", "OSSEC-101", "REPO-IAC-001", "REPO-MNT-013"} <= active_ids



def _documented_api_operations():
    document = (ROOT / "openapi.yaml").read_text(encoding="utf-8")
    documented = {}
    current_path = None
    for line in document.splitlines():
        path_match = re.match(r"^  (/[^:\n]+):\s*$", line)
        if path_match:
            current_path = path_match.group(1)
            documented.setdefault(current_path, set())
            continue
        method_match = re.match(r"^    (get|post|put|patch|delete|options|head|trace):\s*$", line)
        if method_match and current_path:
            documented[current_path].add(method_match.group(1).upper())
        elif line and not line.startswith((" ", "#")):
            current_path = None
    return documented


def _registered_api_operations(app):
    operations = set()
    for rule in app.url_map.iter_rules():
        if not (rule.rule.startswith("/api/") or rule.rule.startswith("/auth/")):
            continue
        path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule.rule)
        operations.update((method, path) for method in rule.methods - {"HEAD", "OPTIONS"})
    return operations


def test_openapi_documents_every_registered_api_route_and_method():
    from backend.app import app

    documented = _documented_api_operations()
    documented_operations = {
        (method, path)
        for path, methods in documented.items()
        for method in methods
    }
    missing = sorted(_registered_api_operations(app) - documented_operations)
    assert not missing, (
        "Flask API routes or methods missing from openapi.yaml:\n"
        + "\n".join(f"{method} {path}" for method, path in missing)
    )


def _assert_iac_coverage_matrix(coverage):
    platforms = ("Dockerfile / Containerfile", "Kubernetes YAML", "Terraform", "GitHub Actions", "Azure Bicep")
    rule_ids = ("REPO-IAC-001", "REPO-IAC-005", "REPO-IAC-008", "REPO-IAC-012", "REPO-IAC-016", "REPO-IAC-018")
    assert all(platform in coverage for platform in platforms)
    assert all(rule_id in coverage for rule_id in rule_ids)


def _assert_reachability_matrix(ecosystems):
    assert "Reachability capability" in ecosystems
    assert all(f"`{state}`" in ecosystems for state in ("imported", "not-imported", "transitive", "unknown"))


def _assert_quality_metric_definitions(coverage):
    metrics = ("unit_size", "unit_complexity", "unit_interfacing", "module_coupling", "component_balance")
    assert all(f"`{metric}`" in coverage for metric in metrics)
    assert "scan.coverage.source_security" in coverage and "mark the scan `partial`" in coverage


def test_repository_analysis_coverage_documents_supported_iac_and_metric_limits():
    coverage = (DOCS / "security" / "repository-analysis-coverage.md").read_text(encoding="utf-8")
    ecosystems = (DOCS / "security" / "package-ecosystem-support.md").read_text(encoding="utf-8")
    _assert_iac_coverage_matrix(coverage)
    _assert_reachability_matrix(ecosystems)
    _assert_quality_metric_definitions(coverage)


def test_openapi_documents_structured_finding_remediation():
    specification = (ROOT / "openapi.yaml").read_text(encoding="utf-8")
    for field in (
        "FindingDetailSuccess",
        "RemediationRecommendation",
        "VerificationGuidance",
        "priority_score",
        "priority_factors",
        "smallest_safe_fix",
        "guidance_basis",
    ):
        assert field in specification
