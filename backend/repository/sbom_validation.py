"""Offline validation against vendored official SBOM JSON schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, RefResolver
from jsonschema.exceptions import ValidationError

_SCHEMA_ROOT = Path(__file__).resolve().parents[2] / "schemas"
_CYCLONEDX_SCHEMA = _SCHEMA_ROOT / "cyclonedx" / "bom-1.5.schema.json"
_CYCLONEDX_REFS = {
    "http://cyclonedx.org/schema/spdx.schema.json": _SCHEMA_ROOT / "cyclonedx" / "spdx.schema.json",
    "http://cyclonedx.org/schema/jsf-0.82.schema.json": _SCHEMA_ROOT / "cyclonedx" / "jsf-0.82.schema.json",
}
_SPDX_SCHEMA = _SCHEMA_ROOT / "spdx" / "spdx-2.3.schema.json"


def _load_schema(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _cyclonedx_resolver(schema: dict[str, Any]) -> RefResolver:
    store = {
        uri: _load_schema(path)
        for uri, path in _CYCLONEDX_REFS.items()
    }
    return RefResolver.from_schema(schema, store=store)


def validate_cyclonedx(document: dict[str, Any]) -> None:
    """Raise ValidationError unless document is valid CycloneDX 1.5 JSON."""
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.5":
        raise ValidationError("Expected a CycloneDX 1.5 BOM")
    schema = _load_schema(_CYCLONEDX_SCHEMA)
    Draft7Validator.check_schema(schema)
    Draft7Validator(schema, resolver=_cyclonedx_resolver(schema)).validate(document)


def validate_spdx(document: dict[str, Any]) -> None:
    """Raise ValidationError unless document is valid SPDX 2.3 JSON."""
    if document.get("spdxVersion") != "SPDX-2.3":
        raise ValidationError("Expected an SPDX 2.3 document")
    schema = _load_schema(_SPDX_SCHEMA)
    Draft7Validator.check_schema(schema)
    Draft7Validator(schema).validate(document)
