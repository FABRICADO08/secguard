"""Safe response metadata for scan lifecycle telemetry."""

from __future__ import annotations

import re

from flask import jsonify


def repository_scan_success_response(application):
    """Return a bounded terminal scan summary and correlation headers."""
    scan = application.repository.get("scan") or {}
    scan_status = "partial" if application.status == "partial" else "completed"
    duration = scan.get("duration_ms")
    duration_ms = duration if type(duration) is int and 0 <= duration <= 3_600_000 else None
    scan_id = str(application.repository.get("scan_id") or "")[:64]
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", scan_id):
        scan_id = ""
    response = jsonify({
        "success": True,
        "application_id": application.id,
        "scan_id": scan_id,
        "scan_status": scan_status,
        "scan_duration_ms": duration_ms,
        "health": application.repository.get("health"),
        "summary": {
            key: value
            for key, value in application.security.items()
            if key not in ("findings", "recommendations")
        },
    })
    response.headers["X-SecGuard-Scan-Outcome"] = scan_status
    if duration_ms is not None:
        response.headers["X-SecGuard-Scan-Duration-Ms"] = str(duration_ms)
    if scan_id:
        response.headers["X-SecGuard-Scan-ID"] = scan_id
    return response, 201
