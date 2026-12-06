"""Shared validation for JSON object request bodies."""

from __future__ import annotations

from typing import Any

from flask import jsonify, request


def json_object_body(
    message: str = "Request body must be a JSON object.",
    *,
    allow_empty: bool = False,
) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
    """Return a JSON object or a ready-to-return 400 response.

    Empty bodies are accepted only for explicitly optional payloads. Invalid
    JSON and valid non-object JSON values are rejected consistently.
    """
    raw = request.get_data(cache=True)
    if not raw and allow_empty:
        return {}, None

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (jsonify({"success": False, "error": message}), 400)
    return payload, None
