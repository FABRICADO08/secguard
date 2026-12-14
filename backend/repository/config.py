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


def _strip_comment(value: str) -> str:
    quote = ""
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def _scalar(raw: str, line: int) -> Any:
    value = raw.strip()
    if not value:
        return None
    if value.startswith('"'):
        try:
            parsed = json.loads(value)
        except ValueError as error:
            raise _error(line, "invalid double-quoted string.") from error
        if not isinstance(parsed, str):
            raise _error(line, "expected a string value.")
        return parsed
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            raise _error(line, "unterminated single-quoted string.")
        return value[1:-1].replace("''", "'")
    if value[0] in "!&*|>" or value.startswith("%"):
        raise _error(line, "YAML tags, anchors, aliases and block scalars are not supported.")
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "~"}:
        return None
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
        return int(value)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", value):
        return float(value)
    if value.startswith(("[", "{")):
        try:
            return json.loads(value)
        except ValueError as error:
            raise _error(line, "inline lists and maps must use valid JSON syntax.") from error
    return value


def _parse_yaml(text: str) -> dict[str, Any]:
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
    if not rows:
        return {}
    if rows[0][0] != 0:
        raise _error(rows[0][2], "the document must start at column one.")

    def block(index: int, indent: int):
        is_list = rows[index][1].startswith("- ")
        result = [] if is_list else {}
        while index < len(rows):
            current_indent, text_value, number = rows[index]
            if current_indent < indent:
                break
            if current_indent > indent:
                raise _error(number, "unexpected indentation.")
            if is_list:
                if not text_value.startswith("- "):
                    raise _error(number, "do not mix list items and mapping keys.")
                raw_value = text_value[2:].strip()
                if not raw_value:
                    raise _error(number, "list items must have a value.")
                result.append(_scalar(raw_value, number))
            else:
                if text_value.startswith("- "):
                    raise _error(number, "do not mix mapping keys and list items.")
                key, separator, raw_value = text_value.partition(":")
                raw_key = key.strip()
                if not separator:
                    raise _error(number, "expected a mapping key followed by ':'.")
                if raw_key.startswith(('"', "'")):
                    key = _scalar(raw_key, number)
                else:
                    key = raw_key
                    if not _KEY.fullmatch(key):
                        raise _error(number, "mapping keys must use letters, numbers, '_' or '-'.")
                if not isinstance(key, str) or not key:
                    raise _error(number, "mapping keys must be non-empty strings.")
                if key in result:
                    raise _error(number, f"duplicate key '{key}'.")
                raw_value = raw_value.strip()
                if raw_value:
                    result[key] = _scalar(raw_value, number)
                elif index + 1 < len(rows) and rows[index + 1][0] > indent:
                    child_indent = rows[index + 1][0]
                    if child_indent != indent + 2:
                        raise _error(rows[index + 1][2], "nested values must be indented by two spaces.")
                    result[key], index = block(index + 1, child_indent)
                    continue
                else:
                    result[key] = {}
            index += 1
        return result, index

    parsed, consumed = block(0, 0)
    if consumed != len(rows) or not isinstance(parsed, dict):
        raise _error(rows[min(consumed, len(rows) - 1)][2], "the root document must be a mapping.")
    return parsed


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise RepositoryConfigError(f"{CONFIG_NAME}: '{name}' must be a mapping.")
    return value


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


def validate_config(document: Any) -> dict[str, Any]:
    root = _mapping(document, "document")
    unknown = sorted(set(root) - TOP_LEVEL)
    if unknown:
        raise RepositoryConfigError(f"{CONFIG_NAME}: unknown top-level key '{unknown[0]}'.")
    version = root.get("version", 1)
    if isinstance(version, bool) or version != 1:
        raise RepositoryConfigError(f"{CONFIG_NAME}: 'version' must be 1.")
    scan = _mapping(root.get("scan", {}), "scan")
    unknown = sorted(set(scan) - SCAN_KEYS)
    if unknown:
        raise RepositoryConfigError(f"{CONFIG_NAME}: unknown scan setting '{unknown[0]}'.")
    owners = _mapping(root.get("owners", {}), "owners")
    clean_owners = {}
    for pattern, owner in owners.items():
        safe_pattern = _path_pattern(pattern, "owners")
        if not isinstance(owner, str) or not owner.strip() or len(owner.strip()) > 120:
            raise RepositoryConfigError(f"{CONFIG_NAME}: owner for '{pattern}' must be a non-empty string (max 120 characters).")
        clean_owners[safe_pattern] = owner.strip()
    gate = _mapping(root.get("gate", {}), "gate")
    unknown = sorted(set(gate) - GATE_KEYS)
    if unknown:
        raise RepositoryConfigError(f"{CONFIG_NAME}: unknown gate setting '{unknown[0]}'.")
    severity = gate.get("new_severity", "high")
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.new_severity must be one of {', '.join(sorted(SEVERITIES))}.")
    rating_drop = gate.get("max_rating_drop", 0.2)
    if isinstance(rating_drop, bool) or not isinstance(rating_drop, (int, float)) or not 0 <= rating_drop <= 5:
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.max_rating_drop must be a number from 0 to 5.")
    fail_licenses = gate.get("fail_on_license_violations", False)
    if not isinstance(fail_licenses, bool):
        raise RepositoryConfigError(f"{CONFIG_NAME}: gate.fail_on_license_violations must be true or false.")
    objectives = _mapping(gate.get("objectives", {}), "gate.objectives")
    unknown = sorted(set(objectives) - OBJECTIVES)
    if unknown:
        raise RepositoryConfigError(f"{CONFIG_NAME}: unknown gate objective '{unknown[0]}'.")
    clean_objectives = {"max_critical": 0}
    bounds = {"max_critical": (0, 10000, True), "max_high": (0, 10000, True),
              "min_maintainability": (0.5, 5.5, False), "min_health": (0, 100, False)}
    for key, value in objectives.items():
        if value is None:
            continue
        low, high, integer = bounds[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
            raise RepositoryConfigError(f"{CONFIG_NAME}: gate.objectives.{key} must be between {low} and {high}.")
        if integer and int(value) != value:
            raise RepositoryConfigError(f"{CONFIG_NAME}: gate.objectives.{key} must be a whole number.")
        clean_objectives[key] = int(value) if integer else float(value)
    return {
        "version": 1,
        "scan": {
            "exclude_paths": _string_list(scan.get("exclude_paths", []), "scan.exclude_paths"),
            "test_path_patterns": _string_list(scan.get("test_path_patterns", []), "scan.test_path_patterns", allow_glob=True),
        },
        "owners": clean_owners,
        "gate": {"new_severity": severity, "max_rating_drop": float(rating_drop),
                 "fail_on_license_violations": fail_licenses, "objectives": clean_objectives},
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
