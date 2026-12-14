from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

import pytest

from backend.repository import ide


def _report(root: Path) -> dict:
    source = root / "src" / "app.py"
    source.parent.mkdir(parents=True)
    source.write_text("password = 'example'\n", encoding="utf-8")
    return {
        "findings": [
            {
                "id": "finding-1",
                "rule_id": "SEC001",
                "severity": "high",
                "title": "Hard-coded secret",
                "description": "A credential is embedded in source.",
                "recommendation": "Move it to a secret store.",
                "location": "src/app.py:1:1",
                "owner": "platform",
                "remediation_url": "https://example.test/rules/SEC001",
            },
            {"id": "outside", "rule_id": "SEC002", "severity": "critical", "location": "../outside.py:1:1"},
        ],
        "configuration": {"gate": {"new_severity": "critical", "max_rating_drop": 0.1}},
        "maintainability": {"rating": 4.1},
        "health": {"overall": {"score": 92}},
    }


def _frames(data: bytes) -> list[dict]:
    messages = []
    stream = BytesIO(data)
    while True:
        message = ide._read_message(stream)
        if message is None:
            return messages
        messages.append(message)


def _assert_editor_payload_location(payload: dict) -> None:
    assert payload["schema_version"] == ide.INTERFACE_VERSION
    assert len(payload["findings"]) == 1
    finding = payload["findings"][0]
    assert finding["uri"].endswith("/src/app.py")
    assert len(finding["diagnostics"]) == 1


def _assert_editor_payload_metadata(payload: dict) -> None:
    diagnostic = payload["findings"][0]["diagnostics"][0]
    assert diagnostic["severity"] == 1
    assert diagnostic["code"] == "SEC001"
    assert diagnostic["data"]["owner"] == "platform"
    assert diagnostic["codeDescription"]["href"] == "https://example.test/rules/SEC001"


def _assert_editor_objective_status(payload: dict) -> None:
    status = payload["objective_status"]
    assert status["status"] == "baseline_required"
    assert status["gate_policy"]["new_severity"] == "critical"
    assert status["maintainability_rating"] == 4.1
    assert status["health_score"] == 92


def _run_lsp_session(root: Path, monkeypatch: pytest.MonkeyPatch):
    calls = []

    def fake_scan(path, repository, **kwargs):
        calls.append((path, repository, kwargs))
        return _report(root)

    monkeypatch.setattr(ide, "scan_repository", fake_scan)
    incoming = b"".join(
        [
            ide._frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": root.as_uri()}}),
            ide._frame({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
            ide._frame({"jsonrpc": "2.0", "id": 2, "method": "shutdown"}),
            ide._frame({"jsonrpc": "2.0", "method": "exit"}),
        ]
    )
    outgoing = BytesIO()
    exit_code = ide.serve(root, BytesIO(incoming), outgoing)
    return exit_code, _frames(outgoing.getvalue()), calls


def _assert_lsp_initialize(messages: list[dict]) -> None:
    initialize = next(message for message in messages if message.get("id") == 1)
    assert initialize["result"]["serverInfo"]["version"] == ide.INTERFACE_VERSION
    assert initialize["result"]["capabilities"]["textDocumentSync"]["save"]["includeText"] is False


def _assert_lsp_diagnostics(messages: list[dict]) -> None:
    diagnostics = [
        message for message in messages
        if message.get("method") == "textDocument/publishDiagnostics"
    ]
    assert len(diagnostics) == 1
    assert diagnostics[0]["params"]["diagnostics"][0]["code"] == "SEC001"


def _assert_lsp_shutdown(messages: list[dict]) -> None:
    shutdown = next(message for message in messages if message.get("id") == 2)
    assert shutdown["result"] is None


def test_editor_adapter_uses_offline_scanning(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        ide,
        "scan_repository",
        lambda path, repository, **kwargs: calls.append(kwargs) or {"findings": []},
    )
    ide._scan(tmp_path, BytesIO())
    assert calls == [{"offline_mode": True}]


def test_versioned_editor_payload_has_locations_severity_and_remediation(tmp_path):
    payload = ide.to_editor_payload(_report(tmp_path), tmp_path)
    _assert_editor_payload_location(payload)
    _assert_editor_payload_metadata(payload)
    _assert_editor_objective_status(payload)


def test_lsp_stdio_server_publishes_diagnostics_and_exits_cleanly(monkeypatch, tmp_path):
    exit_code, messages, calls = _run_lsp_session(tmp_path, monkeypatch)
    assert exit_code == 0
    _assert_lsp_initialize(messages)
    _assert_lsp_diagnostics(messages)
    _assert_lsp_shutdown(messages)
    assert calls[0][2] == {"offline_mode": True}


def test_lsp_message_reader_rejects_oversized_or_malformed_headers():
    with pytest.raises(ValueError, match="Content-Length"):
        ide._read_message(BytesIO(b"Content-Type: application/json\r\n\r\n{}"))


def test_file_uri_path_accepts_only_local_file_uris(tmp_path):
    assert ide._file_uri_path(tmp_path.as_uri()) == tmp_path
    assert ide._file_uri_path("https://example.test/repo") is None
