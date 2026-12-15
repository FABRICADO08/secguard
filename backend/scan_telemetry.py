"""Safe response metadata for scan lifecycle telemetry."""

from __future__ import annotations

import re

from flask import jsonify


def _duration_ms(scan):
    value = scan.get("duration_ms")
    if type(value) is int and 0 <= value <= 3_600_000:
        return value
    return None


def _scan_id(application):
    value = str(application.repository.get("scan_id") or "")[:64]
    if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
        return value
    return ""


def _summary(application):
    return {
        key: value
        for key, value in application.security.items()
        if key not in ("findings", "recommendations")
    }


def _set_header(response, name, value):
    if value is not None and value != "":
        response.headers[name] = str(value)


def repository_scan_success_response(application):
    """Return a bounded terminal scan summary and correlation headers."""
    scan = application.repository.get("scan") or {}
    scan_status = "partial" if application.status == "partial" else "completed"
    duration_ms = _duration_ms(scan)
    scan_id = _scan_id(application)
    response = jsonify({
        "success": True,
        "application_id": application.id,
        "scan_id": scan_id,
        "scan_status": scan_status,
        "scan_duration_ms": duration_ms,
        "health": application.repository.get("health"),
        "summary": _summary(application),
    })
    response.headers["X-SecGuard-Scan-Outcome"] = scan_status
    _set_header(response, "X-SecGuard-Scan-Duration-Ms", duration_ms)
    _set_header(response, "X-SecGuard-Scan-ID", scan_id)
    return response, 201
