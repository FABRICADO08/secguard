"""Tests for the experimental editor-neutral LSP adapter."""

import io
import json
from pathlib import Path

from backend.repository import ide


def _frame(message):
    body = json.dumps(message).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _frames(data):
    stream = io.BytesIO(data)
    messages = []
    while True:
        message = ide._read_message(stream)
        if message is None:
            return messages
        messages.append(message)


def _report(root):
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
    finding = {
        "id": "finding-1",
        "rule_id": "REPO-SEC-001",
        "severity": "high",
        "title": "SQL injection",
        "description": "User-controlled input reaches a query.",
        "recommendation": "Use parameterized queries.",
        "location": "src/app.py:4:2",
        "owner": "Platform",
        "remediation_url": "https://docs.example.test/rules/REPO-SEC-001",
        "evidence": "must-not-be-published",
    }
    outside = {
        "id": "outside",
        "rule_id": "REPO-SEC-002",
        "severity": "critical",
        "title": "Outside workspace",
        "location": "../private/secret.py:1",
    }
    return {
        "findings": [finding, outside],
        "maintainability": {"rating": 4.2},
        "health": {"overall": {"score": 91}},
        "configuration": {"gate": {
            "new_severity": "high",
            "max_rating_drop": 0.2,
            "fail_on_license_violations": False,
            "objectives": {"max_critical": 0},
        }},
    }


def test_versioned_payload_contains_lsp_diagnostic_and_source_range(tmp_path):
    payload = ide.to_editor_payload(_report(tmp_path), tmp_path)
    [entry] = payload["findings"]
    [diagnostic] = entry["diagnostics"]

    assert payload["schema_version"] == "1.0"
    assert entry["uri"] == (tmp_path / "src" / "app.py").as_uri()
    assert diagnostic["severity"] == 1
    assert diagnostic["code"] == "REPO-SEC-001"
    assert diagnostic["range"]["start"] == {"line": 3, "character": 1}
    assert "SQL injection" in diagnostic["message"]
    assert diagnostic["codeDescription"]["href"].endswith("REPO-SEC-001")


def test_versioned_payload_exposes_objective_context(tmp_path):
    payload = ide.to_editor_payload(_report(tmp_path), tmp_path)
    objective = payload["objective_status"]

    assert objective["status"] == "baseline_required"
    assert objective["maintainability_rating"] == 4.2
    assert objective["health_score"] == 91
    assert objective["gate_policy"]["new_severity"] == "high"


def test_versioned_payload_minimizes_data_and_rejects_outside_paths(tmp_path):
    payload = ide.to_editor_payload(_report(tmp_path), tmp_path)
    serialized = json.dumps(payload)
    [diagnostic] = payload["findings"][0]["diagnostics"]

    assert diagnostic["data"]["owner"] == "Platform"
    assert "evidence" not in diagnostic["data"]
    assert "must-not-be-published" not in serialized
    assert "../private/secret.py" not in serialized


def _run_lsp(tmp_path, monkeypatch):
    report = _report(tmp_path)
    calls = []

    def fake_scan(root, repository, offline_mode=False):
        calls.append((root, repository, offline_mode))
        return report

    monkeypatch.setattr(ide, "scan_repository", fake_scan)
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": tmp_path.as_uri()}},
        {"jsonrpc": "2.0", "method": "initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": {}},
        {"jsonrpc": "2.0", "method": "exit"},
    ]
    incoming = io.BytesIO(b"".join(_frame(item) for item in messages))
    output = io.BytesIO()
    assert ide.serve(tmp_path, incoming, output) == 0
    return _frames(output.getvalue()), calls


def test_lsp_server_initializes_with_supported_capabilities(tmp_path, monkeypatch):
    messages, _ = _run_lsp(tmp_path, monkeypatch)
    initialize = next(item for item in messages if item.get("id") == 1)

    assert initialize["result"]["serverInfo"]["version"] == "1.0"
    assert initialize["result"]["capabilities"]["textDocumentSync"]["change"] == 0


def test_lsp_scans_locally_in_offline_mode_and_publishes_diagnostics(tmp_path, monkeypatch):
    messages, calls = _run_lsp(tmp_path, monkeypatch)
    diagnostic = next(item for item in messages if item.get("method") == "textDocument/publishDiagnostics")
    status = next(item for item in messages if item.get("method") == "window/showMessage")

    assert diagnostic["params"]["diagnostics"][0]["code"] == "REPO-SEC-001"
    assert "trusted baseline" in status["params"]["message"]
    assert calls == [(tmp_path.resolve(), {"name": tmp_path.name, "provider": "local"}, True)]


def test_editor_adapter_rejects_non_file_workspace_uris():
    assert ide._file_uri_path("https://example.com/repository") is None
    assert ide._file_uri_path("file:///tmp/repository") == Path("/tmp/repository")


def test_lsp_message_reader_rejects_oversized_or_malformed_headers():
    try:
        ide._read_message(io.BytesIO(b"Content-Length: nope\r\n\r\n{}"))
    except ValueError as error:
        assert "Content-Length" in str(error)
    else:
        raise AssertionError("Malformed Content-Length must be rejected.")
