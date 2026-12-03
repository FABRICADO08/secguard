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
