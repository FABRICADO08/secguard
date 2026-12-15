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
    r"(?:access_token|refresh_token|id_token|token|secret|client_secret|password|passwd|"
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
    if any(_SECRET_QUERY_KEY.fullmatch(key.strip().replace('-', '_')) for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
        raise ValueError(
            "Queued scans do not accept credential-like query parameters. "
            "Remove the credential and scan a public URL."
        )
    assert_target_allowed(url)
    return url


def _public_job(job: dict, include_events: bool = False) -> dict:
    result = job.get("result")
    safe_result = (
        {key: result[key] for key in _PUBLIC_RESULT_FIELDS if key in result}
        if isinstance(result, dict)
        else None
    )
    response = {
        "id": job["id"],
        "kind": job["kind"],
        "status": job["state"],
        "attempts": job["attempts"],
        "max_attempts": job["max_attempts"],
        "progress": job.get("progress") or {},
        "result": safe_result,
        "error_code": job.get("error_code"),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "updated_at": job.get("updated_at"),
    }
    if include_events:
        response["events"] = [
            {
                "event": item["event"],
                "created_at": item["created_at"],
                "metadata": {
                    key: value
                    for key, value in (item.get("metadata") or {}).items()
                    if key in _PUBLIC_EVENT_FIELDS
                },
            }
            for item in job.get("events", [])
        ]
    return response


def _not_found():
    return jsonify({"success": False, "error": "Job not found."}), 404


def _unavailable():
    current_app.logger.exception("Durable scan queue is unavailable.")
    return jsonify({
        "success": False,
        "error": "Asynchronous scanning is temporarily unavailable. Retry later.",
        "code": "job_queue_unavailable",
    }), 503


def register_routes(app):
    @app.post("/api/jobs/url-scan")
    @require_scope(SCAN)
    @rate_limited
    def enqueue_url_scan():
        data, error = json_object_body()
        if error:
            return error
        try:
            url = _scan_url(data.get("url"))
        except BlockedTargetError:
            return jsonify({
                "success": False,
                "error": "Only explicitly allowed public HTTP(S) targets can be queued.",
                "reason": "blocked_target",
            }), 403
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400

        raw_idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not raw_idempotency_key or len(raw_idempotency_key) > 200:
            return jsonify({
                "success": False,
                "error": "Provide an Idempotency-Key header of 1 to 200 characters.",
            }), 400
        idempotency_key = hashlib.sha256(raw_idempotency_key.encode("utf-8")).hexdigest()

        # The complete canonical URL is the queue target identity so an idempotency key
        # cannot silently alias two different paths on the same host.
        target_key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        try:
            job = jobs.enqueue(
                "url_discovery",
                target_key,
                idempotency_key,
                {
                    "url": url,
                    "origin_request_id": current_request_id(),
                },
            )
        except ValueError as error:
            return jsonify({"success": False, "error": str(error)}), 400
        except Exception:
            return _unavailable()
        if job.get("target_key") != target_key:
            return jsonify({
                "success": False,
                "error": "This Idempotency-Key was already used for a different target.",
                "code": "idempotency_key_conflict",
            }), 409
        response = jsonify({"success": True, "job": _public_job(job)})
        response.status_code = 202 if job["state"] in {"queued", "retry_wait", "running"} else 200
        response.headers["Location"] = f"/api/jobs/{job['id']}"
        return response

    @app.get("/api/jobs/<job_id>")
    @require_scope(SCAN)
    @rate_limited
    def get_scan_job(job_id):
        try:
            job = jobs.get(job_id, include_events=True)
        except jobs.JobNotFound:
            return _not_found()
        except Exception:
            return _unavailable()
        if job is None:
            return _not_found()
        return jsonify({"success": True, "job": _public_job(job, include_events=True)})

    @app.post("/api/jobs/<job_id>/cancel")
    @require_scope(SCAN)
    @rate_limited
    def cancel_scan_job(job_id):
        try:
            job = jobs.cancel(job_id)
            job = jobs.get(job_id, include_events=True) or job
        except jobs.JobNotFound:
            return _not_found()
        except Exception:
            return _unavailable()
        return jsonify({"success": True, "job": _public_job(job, include_events=True)})
