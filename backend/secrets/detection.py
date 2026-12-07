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


def _decoded_candidates(value: str) -> list[str]:
    decoded = []
    if len(value) >= 24 and len(value) % 4 == 0:
        try:
            text = base64.b64decode(value, validate=True).decode("utf-8")
            if text.isprintable() and text not in decoded:
                decoded.append(text)
        except (ValueError, UnicodeError):
            pass
    if len(value) >= 40 and len(value) % 2 == 0 and re.fullmatch(r"[a-fA-F0-9]+", value):
        try:
            text = bytes.fromhex(value).decode("utf-8")
            if text.isprintable() and text not in decoded:
                decoded.append(text)
        except (ValueError, UnicodeError):
            pass
    url_decoded = unquote(value)
    if url_decoded != value and url_decoded.isprintable() and url_decoded not in decoded:
        decoded.append(url_decoded)
    return decoded


def detect_line_secrets(line, builtins, config) -> list[tuple[str, str]]:
    if secret_suppressed(line):
        return []
    labelled_patterns = [(label, pattern) for label, pattern in builtins]
    labelled_patterns.extend(
        (item.name, item.compiled) for item in config.custom_patterns
    )
    found = _matches(labelled_patterns, line)
    for assignment in CREDENTIAL_ASSIGNMENT.finditer(line):
        candidate = assignment.group(1).rstrip(".,;")
        if is_placeholder(candidate):
            continue
        if (
            config.entropy_enabled
            and len(candidate) >= config.entropy_min_length
            and shannon_entropy(candidate) >= config.entropy_threshold
        ):
            found.append(("High-entropy credential candidate", candidate))
        for decoded in _decoded_candidates(candidate):
            for label, _matched in _matches(labelled_patterns, decoded):
                found.append((f"Encoded {label}", decoded))
            if (
                config.entropy_enabled
                and len(decoded) >= config.entropy_min_length
                and shannon_entropy(decoded) >= config.entropy_threshold
                and not is_placeholder(decoded)
            ):
                found.append(("Encoded high-entropy credential candidate", decoded))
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
