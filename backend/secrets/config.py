"""Versioned repository and organisation secret-detection configuration."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
CONFIG_PATH = ".secguard/secrets.json"
ENV_CONFIG = "SECGUARD_SECRET_CONFIG_JSON"
MAX_CONFIG_BYTES = 64 * 1024
MAX_PATTERNS = 50
MAX_PATTERN_LENGTH = 200
MAX_SUPPRESSIONS = 500
MAX_HISTORY_COMMITS = 1000
MAX_HISTORY_SECONDS = 120


@dataclass(frozen=True)
class CustomPattern:
    pattern_id: str
    name: str
    version: int
    compiled: re.Pattern[str]


@dataclass(frozen=True)
class SecretSuppression:
    suppression_id: str
    rule_id: str
    path_glob: str
    fingerprint: str
    rationale: str
    expires_at: date


@dataclass(frozen=True)
class SecretScanConfig:
    schema_version: int
    custom_patterns: tuple[CustomPattern, ...]
    suppressions: tuple[SecretSuppression, ...]
    entropy_enabled: bool
    entropy_threshold: float
    entropy_min_length: int
    history_enabled: bool
    history_max_commits: int
    history_timeout_seconds: int
    verification_enabled: bool
    errors: tuple[str, ...]
    expired_suppressions: int
    source_files: tuple[str, ...]

    def is_suppressed(
        self, rule_id: str, path: str, fingerprint: str, today: date | None = None
    ) -> bool:
        current = today or date.today()
        return any(
            suppression.expires_at >= current
            and (not suppression.rule_id or suppression.rule_id == rule_id)
            and (not suppression.path_glob or fnmatch.fnmatchcase(path, suppression.path_glob))
            and (not suppression.fingerprint or suppression.fingerprint == fingerprint)
            for suppression in self.suppressions
        )

    def coverage(self) -> dict[str, Any]:
        return {
            "config_schema_version": self.schema_version,
            "config_sources": list(self.source_files),
            "custom_pattern_count": len(self.custom_patterns),
            "custom_pattern_versions": {
                item.pattern_id: item.version for item in self.custom_patterns
            },
            "entropy": {
                "enabled": self.entropy_enabled,
                "threshold": self.entropy_threshold,
                "minimum_length": self.entropy_min_length,
            },
            "history": {
                "enabled": self.history_enabled,
                "commit_limit": self.history_max_commits if self.history_enabled else 0,
                "timeout_seconds": self.history_timeout_seconds if self.history_enabled else 0,
            },
            "verification_enabled": self.verification_enabled,
            "invalid_configuration_entries": len(self.errors),
            "expired_suppressions": self.expired_suppressions,
        }


def _read_document(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            return None, "Secret configuration exceeds the 64 KiB size limit."
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, None
    except (OSError, UnicodeError, ValueError):
        return None, "Secret configuration is unreadable or invalid JSON."
    if not isinstance(payload, dict):
        return None, "Secret configuration root must be a JSON object."
    return payload, None


def _read_sources(root: Path) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    documents = []
    errors = []
    payload, error = _read_document(root / CONFIG_PATH)
    if error:
        errors.append(error)
    elif payload is not None:
        documents.append((CONFIG_PATH, payload))
    environment = os.environ.get(ENV_CONFIG, "").strip()
    if environment:
        try:
            payload = json.loads(environment)
        except ValueError:
            payload = None
            errors.append("Organisation secret configuration is invalid JSON.")
        if isinstance(payload, dict):
            documents.append((f"environment:{ENV_CONFIG}", payload))
        elif payload is not None:
            errors.append("Organisation secret configuration root must be a JSON object.")
    return documents, errors


def _valid_pattern_name(name: Any) -> bool:
    return isinstance(name, str) and bool(name.strip()) and len(name) <= 80


def _pattern_id(name: str, record: dict[str, Any]) -> tuple[str | None, str | None]:
    pattern_id = record.get("id")
    if pattern_id is None:
        pattern_id = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower()).strip("-")
    valid = isinstance(pattern_id, str) and bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", pattern_id))
    return (pattern_id, None) if valid else (None, "Custom secret pattern has an invalid id.")


def _pattern_version(record: dict[str, Any], pattern_id: str) -> tuple[int | None, str | None]:
    version = record.get("version", 1)
    valid = isinstance(version, int) and not isinstance(version, bool) and version >= 1
    message = None if valid else f"Custom secret pattern {pattern_id} needs a positive integer version."
    return (version, None) if valid else (None, message)


def _pattern_metadata(record: Any):
    if not isinstance(record, dict):
        return None, "Custom secret pattern must be an object."
    name = record.get("name")
    if not _valid_pattern_name(name):
        return None, "Custom secret pattern has an invalid name."
    pattern_id, error = _pattern_id(name, record)
    if error:
        return None, error
    version, error = _pattern_version(record, pattern_id)
    if error:
        return None, error
    if record.get("enabled", True) is not True:
        return False, None
    return (pattern_id, name.strip(), version, record.get("regex")), None


def _safe_regex_subset(source: str) -> bool:
    forbidden = ("(", ")", "*", "+", "?")
    if any(token in source for token in forbidden):
        return False
    if re.search(r"\\\\[1-9]", source) or "(?" in source:
        return False
    return source.count("{") <= 3


def _pattern_source_error(pattern_id: str, source: Any) -> str | None:
    if not isinstance(source, str) or not source or len(source) > MAX_PATTERN_LENGTH:
        return f"Custom secret pattern {pattern_id} has an invalid regex."
    if not _safe_regex_subset(source):
        return f"Custom secret pattern {pattern_id} is outside the safe regex subset."
    bounds = (int(value) for value in re.findall(r"\\d+", source))
    if any(value > 512 for value in bounds):
        return f"Custom secret pattern {pattern_id} exceeds the bounded repetition limit."
    return None


def _compile_safe_regex(pattern_id: str, source: str):
    try:
        compiled = re.compile(source)
    except re.error:
        return None, f"Custom secret pattern {pattern_id} is not a valid regex."
    if compiled.search(""):
        return None, f"Custom secret pattern {pattern_id} must not match an empty string."
    return compiled, None


def _safe_pattern_source(pattern_id: str, source: Any):
    error = _pattern_source_error(pattern_id, source)
    if error:
        return None, error
    return _compile_safe_regex(pattern_id, source)


def _compile_pattern(record: Any) -> tuple[CustomPattern | None, str | None]:
    metadata, error = _pattern_metadata(record)
    if error or metadata is False:
        return None, error
    pattern_id, name, version, source = metadata
    compiled, error = _safe_pattern_source(pattern_id, source)
    if error:
        return None, error
    return CustomPattern(pattern_id, name, version, compiled), None

def _custom_patterns(documents, errors) -> tuple[CustomPattern, ...]:
    patterns: dict[str, CustomPattern] = {}
    for _source, document in documents:
        records = document.get("patterns", [])
        if not isinstance(records, list):
            errors.append("Custom secret patterns must be a JSON array.")
            continue
        for record in records:
            compiled, error = _compile_pattern(record)
            if error:
                errors.append(error)
            elif compiled is not None:
                patterns[compiled.pattern_id] = compiled
    if len(patterns) > MAX_PATTERNS:
        errors.append(f"Only {MAX_PATTERNS} custom secret patterns may be configured.")
    return tuple(list(patterns.values())[:MAX_PATTERNS])


def _entropy_settings(documents, errors) -> tuple[bool, float, int]:
    enabled, threshold, minimum = True, 4.2, 24
    for _source, document in documents:
        value = document.get("entropy", {})
        if not isinstance(value, dict):
            errors.append("Entropy configuration must be an object.")
            continue
        enabled = value.get("enabled", enabled)
        threshold = value.get("threshold", threshold)
        minimum = value.get("minimum_length", minimum)
    if not isinstance(enabled, bool):
        errors.append("Entropy enabled must be a boolean.")
        enabled = True
    try:
        threshold = float(threshold)
    except (TypeError, ValueError):
        threshold = 4.2
        errors.append("Entropy threshold must be numeric.")
    if not 2.5 <= threshold <= 5.5:
        threshold = 4.2
        errors.append("Entropy threshold must be between 2.5 and 5.5.")
    if not isinstance(minimum, int) or isinstance(minimum, bool) or not 16 <= minimum <= 128:
        minimum = 24
        errors.append("Entropy minimum_length must be an integer between 16 and 128.")
    return enabled, threshold, minimum


def _history_settings(documents, errors) -> tuple[bool, int, int]:
    enabled, commits, timeout = False, MAX_HISTORY_COMMITS, MAX_HISTORY_SECONDS
    for _source, document in documents:
        value = document.get("history", {})
        if not isinstance(value, dict):
            errors.append("History configuration must be an object.")
            continue
        enabled = value.get("enabled", enabled)
        commits = value.get("max_commits", commits)
        timeout = value.get("timeout_seconds", timeout)
    if not isinstance(enabled, bool):
        errors.append("History enabled must be a boolean.")
        enabled = False
    if not isinstance(commits, int) or isinstance(commits, bool) or not 1 <= commits <= MAX_HISTORY_COMMITS:
        commits = MAX_HISTORY_COMMITS
        errors.append(f"History max_commits must be between 1 and {MAX_HISTORY_COMMITS}.")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= MAX_HISTORY_SECONDS:
        timeout = MAX_HISTORY_SECONDS
        errors.append(f"History timeout_seconds must be between 1 and {MAX_HISTORY_SECONDS}.")
    return enabled, commits, timeout


def _valid_suppression_rationale(rationale: Any) -> bool:
    return isinstance(rationale, str) and len(rationale.strip()) >= 10


def _has_suppression_selector(selectors: tuple[Any, ...]) -> bool:
    return any(isinstance(item, str) and item.strip() for item in selectors)


def _suppression_selectors_are_strings(selectors: tuple[Any, ...]) -> bool:
    return all(isinstance(item, str) for item in selectors)


def _valid_suppression_fingerprint(fingerprint: str) -> bool:
    return not fingerprint or bool(re.fullmatch(r"[a-f0-9]{16,64}", fingerprint))


def _valid_suppression_selector_lengths(rule_id: str, path_glob: str) -> bool:
    return len(rule_id) <= 80 and len(path_glob) <= 240


def _valid_suppression_selectors(selectors: tuple[Any, ...]) -> bool:
    if not _has_suppression_selector(selectors):
        return False
    if not _suppression_selectors_are_strings(selectors):
        return False
    rule_id, path_glob, fingerprint = selectors
    return _valid_suppression_fingerprint(fingerprint) and _valid_suppression_selector_lengths(rule_id, path_glob)


def _suppression_selectors(record: dict[str, Any], suppression_id: str):
    rationale = record.get("rationale")
    if not _valid_suppression_rationale(rationale):
        return None, f"Secret suppression {suppression_id} requires a rationale of at least ten characters."
    selectors = tuple(record.get(key, "") for key in ("rule_id", "path_glob", "fingerprint"))
    if not _valid_suppression_selectors(selectors):
        return None, f"Secret suppression {suppression_id} has invalid or oversized selectors."
    return (*selectors, rationale.strip()), None

def _suppression(record: Any) -> tuple[SecretSuppression | None, bool, str | None]:
    if not isinstance(record, dict):
        return None, False, "Secret suppression must be an object."
    suppression_id = record.get("id")
    if not isinstance(suppression_id, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{2,64}", suppression_id):
        return None, False, "Secret suppression has an invalid id."
    selectors, error = _suppression_selectors(record, suppression_id)
    if error:
        return None, False, error
    try:
        expiry = date.fromisoformat(record.get("expires_at"))
    except (TypeError, ValueError):
        return None, False, f"Secret suppression {suppression_id} needs an ISO expiry date."
    rule_id, path_glob, fingerprint, rationale = selectors
    item = SecretSuppression(suppression_id, rule_id, path_glob, fingerprint, rationale, expiry)
    return (None, True, None) if expiry < date.today() else (item, False, None)

def _suppressions(documents, errors) -> tuple[tuple[SecretSuppression, ...], int]:
    suppressions = []
    expired = 0
    for _source, document in documents:
        records = document.get("suppressions", [])
        if not isinstance(records, list):
            errors.append("Secret suppressions must be a JSON array.")
            continue
        if len(records) > MAX_SUPPRESSIONS:
            errors.append(f"Only {MAX_SUPPRESSIONS} secret suppressions may be configured.")
            records = records[:MAX_SUPPRESSIONS]
        for record in records:
            suppression, is_expired, error = _suppression(record)
            if error:
                errors.append(error)
            elif is_expired:
                expired += 1
            elif suppression is not None:
                suppressions.append(suppression)
    return tuple(suppressions), expired


def load_secret_config(root: Path) -> SecretScanConfig:
    documents, errors = _read_sources(Path(root))
    valid_documents = []
    for source, document in documents:
        if document.get("schema_version", SCHEMA_VERSION) == SCHEMA_VERSION:
            valid_documents.append((source, document))
        else:
            errors.append(f"Secret configuration {source} has an unsupported schema_version.")
    patterns = _custom_patterns(valid_documents, errors)
    entropy = _entropy_settings(valid_documents, errors)
    history = _history_settings(valid_documents, errors)
    suppressions, expired = _suppressions(valid_documents, errors)
    verification_enabled = any(
        isinstance(document.get("verification"), dict)
        and document["verification"].get("enabled") is True
        for _source, document in valid_documents
    )
    if verification_enabled:
        errors.append(
            "Secret verification is not enabled; candidate values are never sent to third-party services."
        )
    return SecretScanConfig(
        SCHEMA_VERSION,
        patterns,
        suppressions,
        *entropy,
        *history,
        False,
        tuple(errors),
        expired,
        tuple(source for source, _document in valid_documents),
    )
