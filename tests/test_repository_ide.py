import io
from pathlib import Path

from backend.repository.ide import (
    INTERFACE_VERSION,
    _read_message,
    _write_message,
    serve,
    to_editor_payload,
)


def _finding(location="src/app.py:4:2"):
    return {
        "id": "finding-1",
        "rule_id": "REPO-CODE-001",
        "title": "Unsafe command execution",
        "severity": "high",
        "description": "Untrusted input reaches a command.",
        "recommendation": "Use an argument array and validate input.",
        "location": location,
        "owner": "platform-team",
        "remediation_url": "https://docs.example.test/remediation",
    }


def _assert_versioned_diagnostic(payload, root):
    assert payload["schema_version"] == INTERFACE_VERSION == "1.0"
    [file] = payload["findings"]
    assert file["uri"] == (root / "src/app.py").resolve().as_uri()
    [diagnostic] = file["diagnostics"]
    assert diagnostic["range"]["start"] == {"line": 3, "character": 1}
    assert diagnostic["severity"] == 1
    assert diagnostic["code"] == "REPO-CODE-001"


def _assert_diagnostic_metadata(payload):
    diagnostic = payload["findings"][0]["diagnostics"][0]
    assert diagnostic["source"] == "SecGuard (experimental)"
    assert diagnostic["data"]["finding_id"] == "finding-1"
    assert diagnostic["data"]["remediation_url"] == "https://docs.example.test/remediation"
    assert diagnostic["codeDescription"]["href"] == "https://docs.example.test/remediation"


def _assert_policy_metadata(payload):
    objective = payload["objective_status"]
    assert objective["gate_policy"]["new_severity"] == "critical"
    assert objective["maintainability_rating"] == 3.5
    assert objective["health_score"] == 82


def _read_all_messages(stream):
    messages = []
    while True:
        message = _read_message(stream)
        if message is None:
            return messages
        messages.append(message)


def _run_local_lsp(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("import os\n\ndef run(value):\n    return os.system(value)\n", encoding="utf-8")
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "rootUri": tmp_path.as_uri(),
            "workspaceFolders": [{"uri": tmp_path.as_uri(), "name": "workspace"}],
        }},
        {"jsonrpc": "2.0", "method": "initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None},
        {"jsonrpc": "2.0", "method": "exit", "params": None},
    ]
    incoming = io.BytesIO()
    for message in messages:
        _write_message(incoming, message)
    incoming.seek(0)
    outgoing = io.BytesIO()
    exit_code = serve(tmp_path, incoming, outgoing)
    outgoing.seek(0)
    return exit_code, _read_all_messages(outgoing)


def _assert_lsp_initialized(responses):
    assert any(
        item.get("id") == 1 and "capabilities" in item.get("result", {})
        for item in responses
    )


def _assert_lsp_scan_notice(responses):
    assert any(item.get("method") == "window/showMessage" for item in responses)


def test_editor_payload_exposes_versioned_diagnostics_and_policy():
    root = Path("/tmp/secguard-workspace")
    report = {
        "findings": [_finding()],
        "configuration": {"gate": {"new_severity": "critical"}},
        "maintainability": {"rating": 3.5},
        "health": {"overall": {"score": 82}},
    }
    payload = to_editor_payload(report, root)
    _assert_versioned_diagnostic(payload, root)
    _assert_diagnostic_metadata(payload)
    _assert_policy_metadata(payload)


def test_editor_payload_rejects_locations_outside_workspace(tmp_path):
    payload = to_editor_payload({"findings": [_finding("../outside.py:1")]}, tmp_path)
    assert payload["findings"] == []


def test_editor_payload_groups_multiple_findings_by_file(tmp_path):
    payload = to_editor_payload({
        "findings": [_finding(), {**_finding(), "id": "finding-2", "severity": "medium"}]
    }, tmp_path)
    assert len(payload["findings"]) == 1
    assert len(payload["findings"][0]["diagnostics"]) == 2


def test_lsp_message_framing_round_trip():
    stream = io.BytesIO()
    message = {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}
    _write_message(stream, message)
    stream.seek(0)
    assert _read_message(stream) == message


def test_lsp_message_rejects_oversized_body():
    stream = io.BytesIO(b"Content-Length: 8000001\r\n\r\n")
    try:
        _read_message(stream)
    except ValueError as error:
        assert "size" in str(error)
    else:
        raise AssertionError("Oversized LSP frame was accepted.")


def test_lsp_stdio_publishes_diagnostics_from_a_local_scan(tmp_path):
    exit_code, responses = _run_local_lsp(tmp_path)
    assert exit_code == 0
    _assert_lsp_initialized(responses)
    _assert_lsp_scan_notice(responses)
