"""Checksum-verified, network-free metadata snapshots for air-gapped scans."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = "secguard.offline-bundle/1"


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def bundle_digest(document: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in document.items() if key != "sha256"}
    return hashlib.sha256(canonical_json(unsigned)).hexdigest()


def response_key(url: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json({"url": url, "payload": payload})).hexdigest()


class OfflineBundleError(ValueError):
    """The supplied offline metadata bundle is invalid or untrusted."""


def _verify_bundle_checksum(document: dict[str, Any]) -> None:
    supplied = str(document.get("sha256") or "")
    if not supplied or not hmac.compare_digest(supplied, bundle_digest(document)):
        raise OfflineBundleError("Offline bundle SHA-256 checksum does not match its contents.")


def _bundle_timestamp(document: dict[str, Any]) -> datetime:
    try:
        moment = datetime.fromisoformat(str(document.get("generated_at")).replace("Z", "+00:00"))
    except (TypeError, ValueError) as error:
        raise OfflineBundleError("Offline bundle generated_at must be an ISO-8601 timestamp.") from error
    if moment.tzinfo is None:
        raise OfflineBundleError("Offline bundle generated_at must include a timezone.")
    age_seconds = (datetime.now(timezone.utc) - moment.astimezone(timezone.utc)).total_seconds()
    if age_seconds < -86400:
        raise OfflineBundleError("Offline bundle timestamp is in the future.")
    return moment


def _bundle_responses(document: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    get_responses = document.get("get") or {}
    post_responses = document.get("post") or {}
    if not isinstance(get_responses, dict) or not isinstance(post_responses, dict):
        raise OfflineBundleError("Bundle get and post sections must be JSON objects.")
    return get_responses, post_responses


def _validated_bundle(document: dict[str, Any]):
    if document.get("schema") != SCHEMA:
        raise OfflineBundleError(f"Expected bundle schema {SCHEMA}.")
    _verify_bundle_checksum(document)
    moment = _bundle_timestamp(document)
    get_responses, post_responses = _bundle_responses(document)
    return moment, get_responses, post_responses


class OfflineSnapshot:
    """Read-only GET/POST response store; never falls back to the network."""

    def __init__(self, document: dict[str, Any], max_age_days: int = 30) -> None:
        moment, self.get_responses, self.post_responses = _validated_bundle(document)
        self.age_days = max(
            (datetime.now(timezone.utc) - moment.astimezone(timezone.utc)).total_seconds() / 86400,
            0.0,
        )
        self.max_age_days = max_age_days
        self.stale = self.age_days > max_age_days
        self.source = str(document.get("source") or "unspecified")
        self.generated_at = moment.astimezone(timezone.utc).isoformat()
        self.missing_get: set[str] = set()
        self.missing_post: set[str] = set()
        self.hit_get = 0
        self.hit_post = 0

    @classmethod
    def load(cls, path: str | Path, max_age_days: int = 30) -> "OfflineSnapshot":
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise OfflineBundleError(f"Cannot read offline bundle: {error}") from error
        if not isinstance(document, dict):
            raise OfflineBundleError("Offline bundle root must be a JSON object.")
        return cls(document, max_age_days)

    def __call__(self, url: str) -> Any:
        if url not in self.get_responses:
            self.missing_get.add(url)
            return None
        self.hit_get += 1
        return self.get_responses[url]

    def post(self, url: str, payload: dict[str, Any]) -> Any:
        key = response_key(url, payload)
        if key not in self.post_responses:
            self.missing_post.add(key)
            return None
        self.hit_post += 1
        return self.post_responses[key]

    def coverage(self) -> dict[str, Any]:
        return {
            "status": "stale" if self.stale else "current",
            "source": self.source,
            "generated_at": self.generated_at,
            "age_days": round(self.age_days, 2),
            "max_age_days": self.max_age_days,
            "get_responses_used": self.hit_get,
            "post_responses_used": self.hit_post,
            "missing_get_responses": len(self.missing_get),
            "missing_post_responses": len(self.missing_post),
            "missing_get_urls": sorted(self.missing_get)[:20],
            "missing_post_keys": sorted(self.missing_post)[:20],
        }


def build_bundle(
    *,
    generated_at: str,
    source: str,
    get_responses: dict[str, Any],
    post_responses: dict[str, Any],
) -> dict[str, Any]:
    """Build a deterministic bundle; callers must obtain responses from trusted sources."""
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": generated_at,
        "source": source,
        "get": get_responses,
        "post": post_responses,
    }
    document["sha256"] = bundle_digest(document)
    return document

class RecordingSnapshot:
    """Record successful metadata responses during an explicitly online refresh scan."""

    def __init__(self, fetch, post) -> None:
        self.fetch = fetch
        self.poster = post
        self.get_responses: dict[str, Any] = {}
        self.post_responses: dict[str, Any] = {}

    def __call__(self, url: str) -> Any:
        response = self.fetch(url)
        if response is not None:
            self.get_responses[url] = response
        return response

    def post(self, url: str, payload: dict[str, Any]) -> Any:
        response = self.poster(url, payload)
        if response is not None:
            self.post_responses[response_key(url, payload)] = response
        return response

    def write(self, path: str | Path, source: str) -> dict[str, Any]:
        document = build_bundle(
            generated_at=datetime.now(timezone.utc).isoformat(),
            source=source,
            get_responses=self.get_responses,
            post_responses=self.post_responses,
        )
        Path(path).write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return document
