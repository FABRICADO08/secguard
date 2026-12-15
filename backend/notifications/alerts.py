"""Alert when a scan introduces findings at or above the configured severity."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any

from backend.config import settings
from backend.notifications import service
from backend.notifications.channels import Message, configured
from backend.portfolio.objectives import SEVERITY_RANK, new_findings

MAX_LISTED = 10


log = logging.getLogger(__name__)


def threshold() -> str:
    return settings.ALERT_MIN_SEVERITY if settings.ALERT_MIN_SEVERITY in SEVERITY_RANK else "critical"


def application_link(application_id: str) -> str:
    if not settings.PUBLIC_URL:
        return ""
    return f"{settings.PUBLIC_URL}/application-health.html?application={application_id}"


def _safe_finding_title(value: object) -> str:
    """Keep rule summaries useful while removing common credential-shaped values."""
    title = re.sub(r"[\r\n\t]+", " ", str(value or "Security finding"))
    title = re.sub(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|client[_-]?secret)\b\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        title,
    )
    title = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", title)
    return title[:160]

def new_findings_message(
    name: str,
    application_id: str,
    previous: list[dict[str, Any]] | None,
    current: list[dict[str, Any]],
) -> Message | None:
    """The alert for ``current`` compared with the previous scan, or None when nothing is new."""
    severity = threshold()
    # Every finding of the previous scan is comparable, Mendix model findings included.
    added = new_findings({"findings": current}, {"findings": previous or [], "mendix": {"analyzed": True}}, severity)
    if not added:
        return None
    added.sort(key=lambda finding: -SEVERITY_RANK.get(str(finding.get("severity")), 0))
    scope = "critical" if severity == "critical" else f"{severity} or worse"
    noun = "finding" if len(added) == 1 else "findings"
    when = "in its first scan" if previous is None else "since the previous scan"
    lines = [f"{name} has {len(added)} new {scope} {noun} {when}:"]
    # Do not forward scanner evidence, source snippets, URLs or paths to third-party channels.
    # Rule titles are sanitized; stable rule identifiers provide a fallback triage reference.
    lines += [
        f"- [{str(finding.get('severity', '')).upper()}] {_safe_finding_title(finding.get('title'))} ({str(finding.get('rule_id') or 'SECURITY-FINDING')})"
        for finding in added[:MAX_LISTED]
    ]
    if len(added) > MAX_LISTED:
        lines.append(f"...and {len(added) - MAX_LISTED} more.")
    return Message(title=f"SecGuard: new {scope} {noun} in {name}", lines=lines, link=application_link(application_id))


def _dispatch(message: Message) -> int:
    payload = json.dumps(
        {"title": message.title, "lines": message.lines, "link": message.link},
        sort_keys=True,
        separators=(",", ":"),
    )
    dedupe_key = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    try:
        return service.enqueue_event("new_findings", message, dedupe_key=dedupe_key)
    except Exception as error:
        log.warning("SecGuard notification enqueue failed: %s", type(error).__name__)
        return 0


def enabled() -> bool:
    try:
        configured_channels = configured()
        prefs = service.preferences()
        return service.event_enabled("new_findings") and any(
            configured_channels.get(channel) and prefs["channels"].get(channel)
            for channel in configured_channels
        )
    except Exception as error:
        log.warning("SecGuard notification preferences unavailable: %s", type(error).__name__)
        return False


def notify_new_findings(
    name: str,
    application_id: str,
    previous: list[dict[str, Any]] | None,
    current: list[dict[str, Any]],
) -> bool:
    """Queue the alert for delivery; True when at least one channel accepted it."""
    message = new_findings_message(name, application_id, previous, current)
    if message is None:
        return False
    return bool(_dispatch(message))



def notify_retention_failure(result: dict[str, Any]) -> bool:
    """Queue a redacted alert when scheduled retention leaves work incomplete."""
    failed = len(result.get("failed") or [])
    session_error = str(result.get("session_cleanup_error") or "")
    lines = ["A scheduled retention run returned a partial result."]
    if failed:
        lines.append(f"Failed scan deletions: {failed}.")
    if session_error:
        lines.append(f"Expired-session cleanup error: {session_error}.")
    lines.append("Review the authenticated GET /api/retention/runs history.")
    message = Message(title="SecGuard: retention cleanup requires attention", lines=lines)
    dedupe_key = hashlib.sha256(
        json.dumps({"failed": failed, "session_error": session_error}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    try:
        return bool(service.enqueue_event("retention_failure", message, dedupe_key=dedupe_key))
    except Exception as error:
        log.warning("SecGuard retention alert enqueue failed: %s", type(error).__name__)
        return False
