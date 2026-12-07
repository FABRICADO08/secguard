"""Secret candidate detection, entropy scoring, encoding and safe fingerprints."""

from __future__ import annotations

import base64
import hashlib
import math
import re
from collections import Counter
from datetime import date
from urllib.parse import unquote

from backend.repository.code_issues import SecurityIssue
from backend.rules.generic.clientside import is_placeholder

CREDENTIAL_ASSIGNMENT = re.compile(
    r"""(?:key|token|secret|password|credential|auth)[\w-]*\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{16,})""",
    re.IGNORECASE,
)
INLINE_SUPPRESSION = re.compile(
    r"secguard-secret-ignore\s+expires=(\d{4}-\d{2}-\d{2})\s+reason=(.{10,})$",
    re.IGNORECASE,
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def secret_suppressed(line: str, today: date | None = None) -> bool:
    match = INLINE_SUPPRESSION.search(line)
    if not match:
        return False
    try:
        expiry = date.fromisoformat(match.group(1))
    except ValueError:
        return False
    return expiry >= (today or date.today())


def _matches(labelled_patterns, value: str) -> list[tuple[str, str]]:
    matches = []
    for label, pattern in labelled_patterns:
        for match in pattern.finditer(value):
            candidate = match.group(0)
            if not is_placeholder(candidate):
                matches.append((label, candidate))
    return matches


def _decode_base64(value: str) -> str | None:
    if len(value) < 24 or len(value) % 4:
        return None
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (ValueError, UnicodeError):
        return None
    return decoded if decoded.isprintable() else None


def _decode_hex(value: str) -> str | None:
    if len(value) < 40 or len(value) % 2 or not re.fullmatch(r"[a-fA-F0-9]+", value):
        return None
    try:
        decoded = bytes.fromhex(value).decode("utf-8")
    except (ValueError, UnicodeError):
        return None
    return decoded if decoded.isprintable() else None


def _decoded_candidates(value: str) -> list[str]:
    candidates = [_decode_base64(value), _decode_hex(value)]
    url_decoded = unquote(value)
    if url_decoded != value and url_decoded.isprintable():
        candidates.append(url_decoded)
    return list(dict.fromkeys(item for item in candidates if item))


def _entropy_finding(candidate: str, config, label: str) -> tuple[str, str] | None:
    if is_placeholder(candidate) or not config.entropy_enabled:
        return None
    if len(candidate) < config.entropy_min_length:
        return None
    if shannon_entropy(candidate) < config.entropy_threshold:
        return None
    return label, candidate


def _encoded_findings(candidate: str, patterns, config) -> list[tuple[str, str]]:
    findings = []
    for decoded in _decoded_candidates(candidate):
        for label, _matched in _matches(patterns, decoded):
            findings.append((f"Encoded {label}", decoded))
        entropy = _entropy_finding(
            decoded, config, "Encoded high-entropy credential candidate"
        )
        if entropy:
            findings.append(entropy)
    return findings


def detect_line_secrets(line, builtins, config) -> list[tuple[str, str]]:
    if secret_suppressed(line):
        return []
    patterns = list(builtins)
    patterns.extend((item.name, item.compiled) for item in config.custom_patterns)
    found = _matches(patterns, line)
    for assignment in CREDENTIAL_ASSIGNMENT.finditer(line):
        candidate = assignment.group(1).rstrip(".,;")
        entropy = _entropy_finding(
            candidate, config, "High-entropy credential candidate"
        )
        if entropy:
            found.append(entropy)
        found.extend(_encoded_findings(candidate, patterns, config))
    return list(dict.fromkeys(found))

def secret_issue(
    rule_id: str, path: str, line: int, label: str, value: str, commit: str = "", committed_at: str = ""
) -> SecurityIssue:
    details = {
        "kind": label,
        "fingerprint": secret_fingerprint(value),
        "evidence_redacted": True,
        "remediation": "Revoke or rotate the credential, remove it from source control, and move it to a managed secret store.",
    }
    if commit:
        details.update({"commit": commit, "committed_at": committed_at})
    message = (
        f"{label} was committed in {commit[:12]} and is still in the git history."
        if commit else f"{label} was detected; rotate or revoke the credential."
    )
    return SecurityIssue(rule_id, path, line, message, details=details)
