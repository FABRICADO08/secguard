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


def _location(root: Path, value: str) -> tuple[str, dict[str, dict[str, int]]] | None:
    location = str(value or "").replace("\\", "/").strip()
    match = LOCATION_COLUMN.match(location)
    if match:
        filename, line, column = match.groups()
    else:
        match = LOCATION_LINE.match(location)
        if match:
            filename, line = match.groups()
            column = "1"
        else:
            filename, line, column = location, "1", "1"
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


def _finding_diagnostic(finding: dict[str, Any], root: Path) -> tuple[str, dict[str, Any]] | None:
    located = _location(root, str(finding.get("location") or ""))
    if located is None:
        return None
    uri, source_range = located
    severity = str(finding.get("severity") or "informational").lower()
    remediation = str(
        finding.get("remediation_url")
        or finding.get("reference_url")
        or finding.get("url")
        or ""
    )
    title = str(finding.get("title") or finding.get("rule_id") or "Security finding")
    description = str(finding.get("description") or "").strip()
    recommendation = str(finding.get("recommendation") or "").strip()
    message = "\\n\\n".join(part for part in (title, description, recommendation) if part)
    diagnostic: dict[str, Any] = {
        "range": source_range,
        "severity": LSP_SEVERITY.get(severity, 3),
        "code": str(finding.get("rule_id") or "SECGUARD"),
        "source": SOURCE,
        "message": message,
        "data": {
            "interface_version": INTERFACE_VERSION,
            "finding_id": str(finding.get("id") or finding.get("fingerprint") or ""),
            "severity": severity,
            "owner": str(finding.get("owner") or ""),
            "remediation_url": remediation,
        },
    }
    if remediation.startswith(("https://", "http://")):
        diagnostic["codeDescription"] = {"href": remediation}
    return uri, diagnostic


def _objective_status(report: dict[str, Any]) -> dict[str, Any]:
    configuration = report.get("configuration") or {}
    gate_policy = configuration.get("gate") or {
        "new_severity": "high",
        "max_rating_drop": 0.2,
        "fail_on_license_violations": False,
        "objectives": {"max_critical": 0},
    }
    maintainability = report.get("maintainability") or {}
    health = report.get("health") or {}
    overall_health = health.get("overall") if isinstance(health, dict) else {}
    return {
        "status": "baseline_required",
        "message": "Local diagnostics show scan metrics and configured thresholds. Pull-request pass/fail requires a trusted target-branch baseline in CI.",
        "maintainability_rating": maintainability.get("rating") if isinstance(maintainability, dict) else None,
        "health_score": overall_health.get("score") if isinstance(overall_health, dict) else None,
        "gate_policy": gate_policy,
    }


def to_editor_payload(report: dict[str, Any], root: Path) -> dict[str, Any]:
    """Serialize scan results to the stable editor-findings.v1 contract."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in report.get("findings", []):
        if not isinstance(finding, dict):
            continue
        diagnostic = _finding_diagnostic(finding, root)
        if diagnostic is not None:
            uri, item = diagnostic
            grouped[uri].append(item)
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
        except ValueError:
            raise ValueError("Malformed LSP header.")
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
    if parsed.scheme != "file":
        return None
    path = unquote(parsed.path)
    if parsed.netloc and parsed.netloc not in ("", "localhost"):
        return None
    if sys.platform == "win32" and path.startswith("/") and len(path) > 2 and path[2] == ":":
        path = path[1:]
    return Path(path)


def _workspace_root(params: dict[str, Any], fallback: Path) -> Path:
    folders = params.get("workspaceFolders") or []
    if folders and isinstance(folders[0], dict):
        candidate = _file_uri_path(str(folders[0].get("uri") or ""))
        if candidate is not None:
            return candidate.resolve()
    candidate = _file_uri_path(str(params.get("rootUri") or ""))
    return candidate.resolve() if candidate is not None else fallback.resolve()


def _notification(stream: BinaryIO, method: str, params: dict[str, Any]) -> None:
    _write_message(stream, {"jsonrpc": "2.0", "method": method, "params": params})


def _scan_and_publish(
    workspace: Path,
    outgoing: BinaryIO,
    previous_uris: set[str],
) -> set[str]:
    try:
        report = scan_repository(
            workspace,
            {"name": workspace.name or "local-workspace", "provider": "local"},
            offline_mode=True,
        )
        payload = to_editor_payload(report, workspace)
        current = {item["uri"]: item["diagnostics"] for item in payload["findings"]}
        for uri in sorted(previous_uris | set(current)):
            _notification(outgoing, "textDocument/publishDiagnostics", {
                "uri": uri,
                "diagnostics": current.get(uri, []),
            })
        objective = payload["objective_status"]
        count = sum(len(items) for items in current.values())
        _notification(outgoing, "window/showMessage", {
            "type": 3,
            "message": (
                f"SecGuard (experimental): {count} diagnostics across {len(current)} files. "
                f"Policy threshold: {objective['gate_policy']['new_severity']}. "
                "Pull-request pass/fail is evaluated by CI against a trusted baseline."
            ),
        })
        return set(current)
    except Exception as error:
        _notification(outgoing, "window/showMessage", {
            "type": 1,
            "message": f"SecGuard local scan failed: {type(error).__name__}. Check the SecGuard output channel.",
        })
        print(f"SecGuard LSP scan failed: {type(error).__name__}", file=sys.stderr)
        return previous_uris


def _handle_initialize(message: dict[str, Any], workspace: Path, outgoing: BinaryIO) -> Path:
    params = message.get("params") or {}
    workspace = _workspace_root(params, workspace)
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
    return workspace


def _handle_shutdown(message: dict[str, Any], outgoing: BinaryIO) -> bool:
    _write_message(outgoing, {"jsonrpc": "2.0", "id": message.get("id"), "result": None})
    return True


def _handle_unknown_request(message: dict[str, Any], outgoing: BinaryIO) -> None:
    _write_message(outgoing, {
        "jsonrpc": "2.0",
        "id": message.get("id"),
        "error": {"code": -32601, "message": f"Method not supported: {message.get('method', '')}"},
    })


def _dispatch_lsp_message(
    message: dict[str, Any],
    workspace: Path,
    previous_uris: set[str],
    outgoing: BinaryIO,
    shutdown: bool,
) -> tuple[Path, set[str], bool, int | None]:
    method = str(message.get("method") or "")
    if method == "initialize":
        return _handle_initialize(message, workspace, outgoing), previous_uris, shutdown, None
    if method in ("initialized", "textDocument/didSave", "workspace/didChangeWatchedFiles"):
        return workspace, _scan_and_publish(workspace, outgoing, previous_uris), shutdown, None
    if method == "shutdown":
        return workspace, previous_uris, _handle_shutdown(message, outgoing), None
    if method == "exit":
        return workspace, previous_uris, shutdown, 0 if shutdown else 1
    if message.get("id") is not None:
        _handle_unknown_request(message, outgoing)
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
        workspace, previous_uris, shutdown, exit_code = _dispatch_lsp_message(
            message, workspace, previous_uris, outgoing, shutdown
        )
        if exit_code is not None:
            return exit_code
