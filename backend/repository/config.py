"""Safe, schema-validated repository-local SecGuard configuration."""
from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

CONFIG_NAME = "secguard.yml"
SEVERITIES = {"none", "informational", "low", "medium", "high", "critical"}
OBJECTIVES = {"max_critical", "max_high", "min_maintainability", "min_health"}
TOP_LEVEL = {"version", "scan", "owners", "gate"}
SCAN_KEYS = {"exclude_paths", "test_path_patterns"}
GATE_KEYS = {"new_severity", "max_rating_drop", "fail_on_license_violations", "objectives"}
_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")


class RepositoryConfigError(ValueError):
    """Invalid secguard.yml with a safe, actionable diagnostic."""


def _error(line: int, message: str) -> RepositoryConfigError:
    return RepositoryConfigError(f"{CONFIG_NAME}:{line}: {message}")


def _comment_state(char: str, quote: str, escaped: bool) -> tuple[str, bool]:
    if quote == '"':
        if escaped:
            return quote, False
        if char == "\\":
            return quote, True
        if char == quote:
            return "", False
        return quote, False
    if quote:
        return ("", False) if char == quote else (quote, False)
    if char in ("'", '"'):
        return char, False
    return "", False


def _comment_index(value: str) -> int:
    quote = ""
    escaped = False
    for index, char in enumerate(value):
        quote, escaped = _comment_state(char, quote, escaped)
        if not quote and not escaped and char == "#" and (index == 0 or value[index - 1].isspace()):
            return index
    return -1


def _strip_comment(value: str) -> str:
    index = _comment_index(value)
    return (value[:index] if index >= 0 else value).rstrip()


def _double_quoted(value: str, line: int) -> str:
    try:
        parsed = json.loads(value)
    except ValueError as error:
        raise _error(line, "invalid double-quoted string.") from error
    if not isinstance(parsed, str):
        raise _error(line, "expected a string value.")
    return parsed


def _single_quoted(value: str, line: int) -> str:
    if len(value) < 2 or not value.endswith("'"):
        raise _error(line, "unterminated single-quoted string.")
    return value[1:-1].replace("''", "'")


def _inline_json(value: str, line: int) -> Any:
    try:
        return json.loads(value)
    except ValueError as error:
        raise _error(line, "inline lists and maps must use valid JSON syntax.") from error


def _plain_scalar(value: str) -> Any:
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "~"}:
        return None
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
        return int(value)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", value):
        return float(value)
    return value


def _scalar(raw: str, line: int) -> Any:
    value = raw.strip()
    if not value:
        return None
    if value.startswith('"'):
        return _double_quoted(value, line)
    if value.startswith("'"):
        return _single_quoted(value, line)
    if value[0] in "!&*|>" or value.startswith("%"):
        raise _error(line, "YAML tags, anchors, aliases and block scalars are not supported.")
    if value.startswith(("[", "{")):
        return _inline_json(value, line)
    return _plain_scalar(value)


def _rows(text: str) -> list[tuple[int, str, int]]:
    rows = []
    for number, raw in enumerate(text.splitlines(), 1):
        prefix = raw[:len(raw) - len(raw.lstrip())]
        if "\t" in prefix:
            raise _error(number, "tabs are not allowed for indentation; use two spaces.")
        clean = _strip_comment(raw).strip()
        if clean:
            indent = len(raw) - len(raw.lstrip(" "))
            if indent % 2:
                raise _error(number, "indentation must use multiples of two spaces.")
            rows.append((indent, clean, number))
    if rows and rows[0][0] != 0:
        raise _error(rows[0][2], "the document must start at column one.")
    return rows


def _mapping_key(raw_key: str, line: int) -> str:
    if raw_key.startswith(('"', "'")):
        key = _scalar(raw_key, line)
    else:
        key = raw_key
        if not _KEY.fullmatch(key):
            raise _error(line, "mapping keys must use letters, numbers, '_' or '-'.")
    if not isinstance(key, str) or not key:
        raise _error(line, "mapping keys must be non-empty strings.")
    return key


def _nested_value(rows, index: int, indent: int, line: int):
    if index + 1 >= len(rows) or rows[index + 1][0] <= indent:
        return {}, index + 1
    child_indent = rows[index + 1][0]
    if child_indent != indent + 2:
        raise _error(rows[index + 1][2], "nested values must be indented by two spaces.")
    return _parse_block(rows, index + 1, child_indent)


def _mapping_entry(rows, index: int, indent: int, result: dict[str, Any]) -> int:
    _, text_value, line = rows[index]
    raw_key, separator, raw_value = text_value.partition(":")
    if not separator:
        raise _error(line, "expected a mapping key followed by ':'.")
    key = _mapping_key(raw_key.strip(), line)
    if key in result:
        raise _error(line, f"duplicate key '{key}'.")
    raw_value = raw_value.strip()
    if raw_value:
        result[key] = _scalar(raw_value, line)
        return index + 1
    result[key], consumed = _nested_value(rows, index, indent, line)
    return consumed


def _parse_mapping_block(rows, index: int, indent: int):
    result = {}
    while index < len(rows):
        current_indent, text_value, line = rows[index]
        if current_indent < indent:
            break
        if current_indent > indent:
            raise _error(line, "unexpected indentation.")
        if text_value.startswith("- "):
            raise _error(line, "do not mix mapping keys and list items.")
        index = _mapping_entry(rows, index, indent, result)
    return result, index


def _parse_list_block(rows, index: int, indent: int):
    result = []
    while index < len(rows):
        current_indent, text_value, line = rows[index]
        if current_indent < indent:
            break
        if current_indent > indent:
            raise _error(line, "unexpected indentation.")
        if not text_value.startswith("- "):
            raise _error(line, "do not mix list items and mapping keys.")
        raw_value = text_value[2:].strip()
        if not raw_value:
            raise _error(line, "list items must have a value.")
        result.append(_scalar(raw_value, line))
        index += 1
    return result, index


def _parse_block(rows, index: int, indent: int):
    if rows[index][1].startswith("- "):
        return _parse_list_block(rows, index, indent)
    return _parse_mapping_block(rows, index, indent)


def _parse_yaml(text: str) -> dict[str, Any]:
    rows = _rows(text)
    if not rows:
        return {}
    parsed, consumed = _parse_block(rows, 0, 0)
    if consumed != len(rows) or not isinstance(parsed, dict):
        line = rows[min(consumed, len(rows) - 1)][2]
        raise _error(line, "the root document must be a mapping.")
    return parsed


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise RepositoryConfigError(f"{CONFIG_NAME}: '{name}' must be a mapping.")
    return value


def _reject_unknown(mapping: dict[str, Any], allowed: set[str], scope: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise RepositoryConfigError(f"{CONFIG_NAME}: unknown {scope} key '{unknown[0]}'.")


def _path_pattern(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RepositoryConfigError(f"{CONFIG_NAME}: {name} entries must be non-empty strings.")
    pattern = value.strip().replace("\\", "/")
    path = PurePosixPath(pattern)
    if path.is_absolute() or ".." in path.parts or pattern.startswith("~"):
        raise RepositoryConfigError(f"{CONFIG_NAME}: {name} must be repository-relative and cannot contain '..'.")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = pattern.rstrip("/")
    if not pattern:
        raise RepositoryConfigError(f"{CONFIG_NAME}: {name} must identify a repository-relative path.")
    return pattern


def _string_list(value: Any, name: str, allow_glob: bool = False) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise RepositoryConfigError(f"{CONFIG_NAME}: '{name}' must be a list of paths.")
    paths = tuple(_path_pattern(item, name) for item in value)
    if not allow_glob and any(any(char in path for char in "*?[") for path in paths):
        raise RepositoryConfigError(f"{CONFIG_NAME}: '{name}' entries must be directory paths, not glob patterns.")
    return paths


def _validate_scan(value: Any) -> dict[str, tuple[str, ...]]:
    scan = _mapping(value, "scan")
    _reject_unknown(scan, SCAN_KEYS, "scan setting")
    return {
        "exclude_paths": _string_list(scan.get("exclude_paths", []), "scan.exclude_paths"),
        "test_path_patterns": _string_list(
            scan.get("test_path_patterns", []), "scan.test_path_patterns", allow_glob=True
        ),
    }


def _validate_owners(value: Any) -> dict[str, str]:
    owners = _mapping(value, "owners")
    clean = {}
    for pattern, owner in owners.items():
        safe_pattern = _path_pattern(pattern, "owners")
        if not isinstance(owner, str) or not owner.strip() or len(owner.strip()) > 120:
            raise RepositoryConfigError(f"{CONFIG_NAME}: owner for '{pattern}' must be a non-empty string (max 120 characters).")
        clean[safe_pattern] = owner.strip()
    return clean


def _validate_objectives(value: Any) -> dict[str, int | float]:
    objectives = _mapping(value, "gate.objectives")
    _reject_unknown(objectives, OBJECTIVES, "gate objective")
    bounds = {
        "max_critical": (0, 10000, True),
        "max_high": (0, 10000, True),
        "min_maintainability": (0.5, 5.5, False),
        "min_health": (0, 100, False),
    }
    clean: dict[str, int | float] = {"max_critical": 0}
    for key, item in objectives.items():
        if item is None:
            continue
        low, high, integer = bounds[key]
        valid = not isinstance(item, bool) and isinstance(item, (int, float)) and low <= item <= high
        if not valid:
            raise RepositoryConfigError(f"{CONFIG_NAME}: gate.objectives.{key} must be between {low} and {high}.")
        if integer and int(item) != item:
            raise RepositoryConfigError(f"{CONFIG_NAME}: gate.objectives.{key} must be a whole number.")
        clean[key] = int(item) if integer else float(item)
    return clean


def _validate_gate(value: Any) -> dict[str, Any]:
    gate = _mapping(value, "gate")
    _reject_unknown(gate, GATE_KEYS, "gate setting")
    severity = gate.get("new_severity", "high")
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.new_severity must be one of {', '.join(sorted(SEVERITIES))}.")
    rating_drop = gate.get("max_rating_drop", 0.2)
    valid_drop = not isinstance(rating_drop, bool) and isinstance(rating_drop, (int, float)) and 0 <= rating_drop <= 5
    if not valid_drop:
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.max_rating_drop must be a number from 0 to 5.")
    fail_licenses = gate.get("fail_on_license_violations", False)
    if not isinstance(fail_licenses, bool):
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.fail_on_license_violations must be true or false.")
    return {
        "new_severity": severity,
        "max_rating_drop": float(rating_drop),
        "fail_on_license_violations": fail_licenses,
        "objectives": _validate_objectives(gate.get("objectives", {})),
    }


def validate_config(document: Any) -> dict[str, Any]:
    root = _mapping(document, "document")
    _reject_unknown(root, TOP_LEVEL, "top-level")
    version = root.get("version", 1)
    if isinstance(version, bool) or version != 1:
        raise RepositoryConfigError(f"{CONFIG_NAME}: 'version' must be 1.")
    return {
        "version": 1,
        "scan": _validate_scan(root.get("scan", {})),
        "owners": _validate_owners(root.get("owners", {})),
        "gate": _validate_gate(root.get("gate", {})),
    }


def load_config(root: Path) -> dict[str, Any]:
    """Load root/secguard.yml; an absent file means safe defaults."""
    path = Path(root).resolve() / CONFIG_NAME
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return validate_config({})
    except OSError as error:
        raise RepositoryConfigError(f"{CONFIG_NAME}: could not read the file: {error.strerror or 'I/O error'}.") from error
    try:
        return validate_config(_parse_yaml(text))
    except RepositoryConfigError:
        raise
    except Exception as error:
        raise RepositoryConfigError(f"{CONFIG_NAME}: invalid YAML ({type(error).__name__}).") from error
