"""Experimental, editor-neutral LSP adapter for local SecGuard scans."""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse

from backend.repository.scanner import scan_repository

INTERFACE_VERSION = "1.0"
SOURCE = "SecGuard (experimental)"
LSP_SEVERITY = {
    "critical": 1,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "info": 4,
}
LOCATION_LINE = re.compile(r"^(.*?):(\d+)$")
LOCATION_COLUMN = re.compile(r"^(.*?):(\d+):(\d+)$")
DEFAULT_GATE_POLICY = {
    "new_severity": "high",
    "max_rating_drop": 0.2,
    "fail_on_license_violations": False,
    "objectives": {"max_critical": 0},
}


def _location(root: Path, value: str) -> tuple[str, dict[str, dict[str, int]]] | None:
    location = str(value or "").replace("\\", "/").strip()
    match = LOCATION_COLUMN.match(location)
    if match:
        filename, line, column = match.groups()
    else:
        match = LOCATION_LINE.match(location)
        filename, line, column = (match.group(1), match.group(2), "1") if match else (location, "1", "1")
    if not filename:
        return None
    path = Path(filename)
    if not path.is_absolute():
        path = root / path
    try:
        resolved = path.resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    start_line = max(int(line) - 1, 0)
    start_column = max(int(column) - 1, 0)
    return resolved.as_uri(), {
        "start": {"line": start_line, "character": start_column},
        "end": {"line": start_line, "character": start_column + 1},
    }


def _remediation_url(finding: dict[str, Any]) -> str:
    return str(finding.get("remediation_url") or finding.get("reference_url") or finding.get("url") or "")


def _diagnostic_message(finding: dict[str, Any]) -> str:
    parts = [
        str(finding.get("title") or finding.get("rule_id") or "Security finding"),
        str(finding.get("description") or "").strip(),
        str(finding.get("recommendation") or "").strip(),
    ]
    return "\\n\\n".join(part for part in parts if part)


def _diagnostic_data(finding: dict[str, Any], severity: str, remediation: str) -> dict[str, str]:
    return {
        "interface_version": INTERFACE_VERSION,
        "finding_id": str(finding.get("id") or finding.get("fingerprint") or ""),
        "severity": severity,
        "owner": str(finding.get("owner") or ""),
        "remediation_url": remediation,
    }


def _diagnostic(finding: dict[str, Any], root: Path):
    located = _location(root, str(finding.get("location") or ""))
    if not located:
        return None
    uri, source_range = located
    severity = str(finding.get("severity") or "informational").lower()
    remediation = _remediation_url(finding)
    diagnostic = {
        "range": source_range,
        "severity": LSP_SEVERITY.get(severity, 3),
        "code": str(finding.get("rule_id") or "SECGUARD"),
        "source": SOURCE,
        "message": _diagnostic_message(finding),
        "data": _diagnostic_data(finding, severity, remediation),
    }
    if remediation.startswith(("https://", "http://")):
        diagnostic["codeDescription"] = {"href": remediation}
    return uri, diagnostic

def _objective_status(report: dict[str, Any]) -> dict[str, Any]:
    configuration = report.get("configuration") or {}
    maintainability = report.get("maintainability") or {}
    health = report.get("health") or {}
    overall = health.get("overall") if isinstance(health, dict) else {}
    return {
        "status": "baseline_required",
        "message": (
            "Local diagnostics show scan metrics and configured thresholds. "
            "Pull-request pass/fail requires a trusted target-branch baseline in CI."
        ),
        "maintainability_rating": maintainability.get("rating") if isinstance(maintainability, dict) else None,
        "health_score": overall.get("score") if isinstance(overall, dict) else None,
        "gate_policy": configuration.get("gate") or DEFAULT_GATE_POLICY,
    }


def to_editor_payload(report: dict[str, Any], root: Path) -> dict[str, Any]:
    """Serialize scan results to the stable editor-findings.v1 contract."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in report.get("findings", []):
        if isinstance(finding, dict):
            item = _diagnostic(finding, root)
            if item:
                grouped[item[0]].append(item[1])
    return {
        "schema_version": INTERFACE_VERSION,
        "findings": [
            {"uri": uri, "diagnostics": diagnostics}
            for uri, diagnostics in sorted(grouped.items())
        ],
        "objective_status": _objective_status(report),
    }


def _read_message(stream: BinaryIO) -> dict[str, Any] | None:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b"\r\n", b"\n"):
            break
        try:
            name, value = line.decode("ascii").split(":", 1)
        except ValueError as error:
            raise ValueError("Malformed LSP header.") from error
        headers[name.strip().lower()] = value.strip()
    try:
        length = int(headers["content-length"])
    except (KeyError, ValueError) as error:
        raise ValueError("LSP message is missing a valid Content-Length header.") from error
    if length < 0 or length > 8_000_000:
        raise ValueError("LSP message size is outside the supported limit.")
    body = stream.read(length)
    if len(body) != length:
        raise ValueError("LSP message ended before Content-Length bytes were received.")
    message = json.loads(body.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("LSP message must be a JSON object.")
    return message


def _write_message(stream: BinaryIO, message: dict[str, Any]) -> None:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    stream.flush()


def _file_uri_path(uri: str) -> Path | None:
    parsed = urlparse(uri)
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        return None
    path = unquote(parsed.path)
    if sys.platform == "win32" and path.startswith("/") and len(path) > 2 and path[2] == ":":
        path = path[1:]
    return Path(path)


def _workspace_root(params: dict[str, Any], fallback: Path) -> Path:
    folders = params.get("workspaceFolders") or []
    candidate = _file_uri_path(str(folders[0].get("uri") or "")) if folders and isinstance(folders[0], dict) else None
    candidate = candidate or _file_uri_path(str(params.get("rootUri") or ""))
    return candidate.resolve() if candidate else fallback.resolve()


def _notification(stream: BinaryIO, method: str, params: dict[str, Any]) -> None:
    _write_message(stream, {"jsonrpc": "2.0", "method": method, "params": params})


def _publish_scan(workspace: Path, outgoing: BinaryIO, previous_uris: set[str]) -> set[str]:
    try:
        report = scan_repository(
            workspace,
            {"name": workspace.name or "local-workspace", "provider": "local"},
            offline_mode=True,
        )
        payload = to_editor_payload(report, workspace)
        current = {item["uri"]: item["diagnostics"] for item in payload["findings"]}
        _publish_diagnostics(outgoing, previous_uris | set(current), current)
        _publish_status(outgoing, payload["objective_status"], current)
        return set(current)
    except Exception as error:
        _publish_error(outgoing, error)
        return previous_uris


def _publish_diagnostics(outgoing: BinaryIO, uris: set[str], current: dict[str, Any]) -> None:
    for uri in sorted(uris):
        _notification(outgoing, "textDocument/publishDiagnostics", {
            "uri": uri,
            "diagnostics": current.get(uri, []),
        })


def _publish_status(outgoing: BinaryIO, objective: dict[str, Any], current: dict[str, Any]) -> None:
    count = sum(len(items) for items in current.values())
    _notification(outgoing, "window/showMessage", {
        "type": 3,
        "message": (
            f"SecGuard (experimental): {count} diagnostics across {len(current)} files. "
            f"Policy threshold: {objective['gate_policy']['new_severity']}. "
            "Pull-request pass/fail is evaluated by CI against a trusted baseline."
        ),
    })


def _publish_error(outgoing: BinaryIO, error: Exception) -> None:
    _notification(outgoing, "window/showMessage", {
        "type": 1,
        "message": f"SecGuard local scan failed: {type(error).__name__}. Check the SecGuard output channel.",
    })
    print(f"SecGuard LSP scan failed: {type(error).__name__}", file=sys.stderr)


def _initialize(message: dict[str, Any], workspace: Path, outgoing: BinaryIO) -> Path:
    params = message.get("params") or {}
    _write_message(outgoing, {
        "jsonrpc": "2.0",
        "id": message.get("id"),
        "result": {
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 0, "save": {"includeText": False}},
                "workspace": {"workspaceFolders": {"supported": True, "changeNotifications": False}},
            },
            "serverInfo": {"name": "SecGuard LSP (experimental)", "version": INTERFACE_VERSION},
        },
    })
    return _workspace_root(params, workspace)


def _handle_message(
    message: dict[str, Any],
    workspace: Path,
    outgoing: BinaryIO,
    previous_uris: set[str],
    shutdown: bool,
) -> tuple[Path, set[str], bool, int | None]:
    method = str(message.get("method") or "")
    if method == "initialize":
        return _initialize(message, workspace, outgoing), previous_uris, shutdown, None
    if method in ("initialized", "textDocument/didSave", "workspace/didChangeWatchedFiles"):
        return workspace, _publish_scan(workspace, outgoing, previous_uris), shutdown, None
    if method == "shutdown":
        _write_message(outgoing, {"jsonrpc": "2.0", "id": message.get("id"), "result": None})
        return workspace, previous_uris, True, None
    if method == "exit":
        return workspace, previous_uris, shutdown, 0 if shutdown else 1
    if message.get("id") is not None:
        _write_message(outgoing, {
            "jsonrpc": "2.0",
            "id": message["id"],
            "error": {"code": -32601, "message": f"Method not supported: {method}"},
        })
    return workspace, previous_uris, shutdown, None


def serve(root: Path, input_stream: BinaryIO | None = None, output_stream: BinaryIO | None = None) -> int:
    """Serve a deliberately small push-diagnostics LSP over stdio."""
    incoming = input_stream or sys.stdin.buffer
    outgoing = output_stream or sys.stdout.buffer
    workspace = Path(root).resolve()
    previous_uris: set[str] = set()
    shutdown = False
    while True:
        message = _read_message(incoming)
        if message is None:
            return 0
        workspace, previous_uris, shutdown, exit_code = _handle_message(
            message, workspace, outgoing, previous_uris, shutdown
        )
        if exit_code is not None:
            return exit_code
