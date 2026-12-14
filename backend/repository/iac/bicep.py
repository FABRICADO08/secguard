"""Azure Bicep security checks for public access and transport settings."""

from __future__ import annotations

import re

from backend.repository.code_issues import SecurityIssue, snippet, suppressed

# Bicep is declarative: inspect property assignments rather than evaluating templates.
# Keep rules deliberately narrow; expressions/parameters that cannot be resolved are
# not treated as secure or insecure by guessing.
_RULES = (
    (
        "REPO-IAC-016",
        re.compile(r"^\s*allowBlobPublicAccess\s*:\s*true\s*(?:\s*//.*)?$", re.IGNORECASE),
        "Storage account permits anonymous public blob access.",
    ),
    (
        "REPO-IAC-017",
        re.compile(r"^\s*publicNetworkAccess\s*:\s*['\"]Enabled['\"]\s*(?:\s*//.*)?$", re.IGNORECASE),
        "Resource permits access from public networks.",
    ),
    (
        "REPO-IAC-018",
        re.compile(r"^\s*minimumTlsVersion\s*:\s*['\"](?:1\.0|1\.1)['\"]\s*(?:\s*//.*)?$", re.IGNORECASE),
        "Resource permits a TLS version older than 1.2.",
    ),
)


def bicep_issues(path: str, text: str) -> list[SecurityIssue]:
    """Report explicit insecure Bicep property values; unresolved expressions are omitted."""
    issues: list[SecurityIssue] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("//") or suppressed(line):
            continue
        for rule_id, pattern, message in _RULES:
            if pattern.search(line):
                issues.append(SecurityIssue(rule_id, path, number, message, snippet(line)))
                break
    return issues
