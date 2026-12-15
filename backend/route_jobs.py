"""Authenticated API for durable asynchronous scan jobs."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit

from flask import current_app, jsonify, request

from backend.config.observability import current_request_id
from backend.discovery.fingerprint import validate_url
from backend.request_validation import json_object_body
from backend.security.auth import SCAN, require_scope
from backend.security.rate_limit import rate_limited
from backend.security.targets import BlockedTargetError, assert_target_allowed
from backend.storage import jobs

_SECRET_QUERY_KEY = re.compile(
    r"(?:access_token|auth_token|refresh_token|id_token|token|secret|client_secret|password|passwd|"
    r"authorization|auth|session|signature|(?:x_)?api_key|access_key|key|code|email|"
    r"phone|mobile|user|account|address|customer)",
    re.IGNORECASE,
)
_PUBLIC_RESULT_FIELDS = ("application_id", "scan_status", "error_code")
_PUBLIC_EVENT_FIELDS = ("worker_id", "attempt", "error_code", "kind")


def _scan_url(value: object) -> str:
    url = validate_url(str(value or ""))
    parsed = urlsplit(url)
    if parsed.fragment:
        raise ValueError("Queued scans do not accept URL fragments.")
    if any(
        _SECRET_QUERY_KEY.fullmatch(key.strip().replace("-", "_"))
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
    ):
        raise ValueError("Queued scans do not accept credential-like query parameters.")
    assert_target_allowed(url)
    return url


def _validated_url_response(value: object):
    try:
        return _scan_url(value), None
    except BlockedTargetError:
        return None, (jsonify({
            "success": False,
            "error": "Only explicitly allowed public HTTP(S) targets can be queued.",
            "reason": "blocked_target",
        }), 403)
    except ValueError as error:
        return None, (jsonify({"success": False, "error": str(error)}), 400)


def _request_idempotency_key():
    raw_key = request.headers.get("Idempotency-Key", "").strip()
    if not raw_key or len(raw_key) > 200:
        return None
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _create_url_job(url: str, idempotency_key: str):
    target_key = hashlib.sha256(url.encode("utf-8")).hexdigest()
    try:
        job = jobs.enqueue(
            "url_discovery",
            target_key,
            idempotency_key,
            {"url": url, "origin_request_id": current_request_id()},
        )
    except ValueError as error:
        return None, (jsonify({"success": False, "error": str(error)}), 400)
    except Exception:
        return None, _unavailable()
    if job.get("target_key") != target_key:
        return None, (jsonify({
            "success": False,
            "error": "This Idempotency-Key was already used for a different target.",
            "code": "idempotency_key_conflict",
        }), 409)
    return job, None


def _enqueue_response(job: dict):
    response = jsonify({"success": True, "job": _public_job(job)})
    response.status_code = 202 if job["state"] in {"queued", "retry_wait", "running"} else 200
    response.headers["Location"] = f"/api/jobs/{job['id']}"
    return response


def _public_job(job: dict, include_events: bool = False) -> dict:
    result = job.get("result") if isinstance(job.get("result"), dict) else {}
    progress = job.get("progress") if isinstance(job.get("progress"), dict) else {}
    public = {
        "id": str(job.get("id") or ""),
        "kind": str(job.get("kind") or ""),
        "status": str(job.get("state") or "unknown"),
        "attempts": int(job.get("attempts") or 0),
        "max_attempts": int(job.get("max_attempts") or 0),
        "progress": {
            key: progress[key]
            for key in ("stage", "completed", "total")
            if key in progress
        },
        "result": {
            key: result[key]
            for key in ("application_id", "scan_status", "error_code")
            if key in result
        },
        "error_code": str(job.get("error_code") or ""),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "updated_at": job.get("updated_at"),
    }
    if include_events:
        events = job.get("events") if isinstance(job.get("events"), list) else []
        public["events"] = [
            {
                "event": str(item.get("event") or ""),
                "created_at": item.get("created_at"),
                "metadata": {
                    key: value
                    for key, value in (item.get("metadata") or {}).items()
                    if key in {"worker_id", "attempt", "error_code", "kind", "request_id"}
                },
            }
            for item in events
        ]
    return public


def _not_found():
    return jsonify({"success": False, "error": "Background job not found."}), 404


def _unavailable():
    current_app.logger.exception("Background job storage is unavailable.")
    return jsonify({
        "success": False,
        "error": "Background job storage is temporarily unavailable.",
    }), 503


def _enqueue_url_scan():
    data, error = json_object_body()
    if error:
        return error
    url, error_response = _validated_url_response(data.get("url"))
    if error_response:
        return error_response
    idempotency_key = _request_idempotency_key()
    if not idempotency_key:
        return jsonify({
            "success": False,
            "error": "Provide an Idempotency-Key header of 1 to 200 characters.",
        }), 400
    job, error_response = _create_url_job(url, idempotency_key)
    if error_response:
        return error_response
    return _enqueue_response(job)


def _get_scan_job(job_id: str):
    try:
        job = jobs.get(job_id, include_events=True)
    except jobs.JobNotFound:
        return _not_found()
    except Exception:
        return _unavailable()
    if job is None:
        return _not_found()
    return jsonify({"success": True, "job": _public_job(job, include_events=True)})


def _cancel_scan_job(job_id: str):
    try:
        job = jobs.cancel(job_id)
        job = jobs.get(job_id, include_events=True) or job
    except jobs.JobNotFound:
        return _not_found()
    except Exception:
        return _unavailable()
    return jsonify({"success": True, "job": _public_job(job, include_events=True)})


def register_routes(app):
    @app.post("/api/jobs/url-scan")
    @require_scope(SCAN)
    @rate_limited
    def enqueue_url_scan():
        return _enqueue_url_scan()

    @app.get("/api/jobs/<job_id>")
    @require_scope(SCAN)
    @rate_limited
    def get_scan_job(job_id):
        return _get_scan_job(job_id)

    @app.post("/api/jobs/<job_id>/cancel")
    @require_scope(SCAN)
    @rate_limited
    def cancel_scan_job(job_id):
        return _cancel_scan_job(job_id)
