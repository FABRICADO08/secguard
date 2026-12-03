import csv
import hashlib
import io
import json
from contextlib import contextmanager

from backend.config import settings
from backend.storage import audit, db

REMOTE = {"REMOTE_ADDR": "203.0.113.7"}


def _entries():
    return audit.recent(100)


def _record(at=100.0, actor="github:octocat", action="scan.execute", target="application:app-1", **extra):
    audit.record({
        "at": at, "actor": actor, "action": action, "target": target,
        "method": "POST", "path": "/api/scan", "status": 200,
        "outcome": "success", "address": "127.0.0.1",
        "request_id": "req-test", "metadata": {"endpoint": "scan"},
        **extra,
    })


def test_state_changing_requests_are_recorded(client):
    response = client.put("/api/teams?token=secret", json={"teams": []}, headers={"X-Request-ID": "req-teams-1"})
    entry = _entries()[0]
    assert entry["actor"] == "local"
    assert (entry["method"], entry["path"], entry["status"]) == ("PUT", "/api/teams", response.status_code)
    assert entry["address"] == ""
    assert entry["action"] == "portfolio.teams.update"
    assert entry["outcome"] == "success"
    assert entry["request_id"] == "req-teams-1"


def test_application_scan_and_finding_workflows_have_stable_actions(client):
    client.post("/api/discover", json={})
    client.post("/api/repositories/register", json={})
    client.put("/api/applications/app-1/findings/f-1/workflow", json={})
    actions = {entry["action"] for entry in _entries()}
    assert "scan.url.execute" in actions
    assert "application.repository.register" in actions
    assert "finding.workflow.update" in actions


def test_audit_records_do_not_capture_query_strings_or_request_bodies(client):
    client.put("/api/teams?token=do-not-store", json={"secret": "body-secret"})
    entry = _entries()[0]
    assert entry["path"] == "/api/teams"
    assert "do-not-store" not in json.dumps(entry)
    assert "body-secret" not in json.dumps(entry)


def test_reads_are_not_recorded(client):
    client.get("/api/teams")
    client.get("/api/health")
    assert _entries() == []


def test_refused_requests_are_recorded_as_anonymous(client):
    response = client.delete("/api/applications/missing", environ_base=REMOTE)
    entry = _entries()[0]
    assert entry["actor"] == "anonymous" and entry["status"] == response.status_code
    assert entry["address"] == ""
    assert "203.0.113.7" not in json.dumps(entry)
    assert entry["outcome"] == "denied"


def test_the_token_holder_is_recorded_as_api_token(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    client.put("/api/teams", json={"teams": []}, headers={"Authorization": "Bearer t0ken"}, environ_base=REMOTE)
    assert _entries()[0]["actor"] == "api-token"


def test_administrators_read_the_log_newest_first(client):
    client.put("/api/teams", json={"teams": []})
    client.put("/api/objectives", json={})
    response = client.get("/api/audit")
    assert response.status_code == 200
    paths = [entry["path"] for entry in response.get_json()["entries"]]
    assert paths == ["/api/objectives", "/api/teams"]
    assert response.get_json()["entries"][0]["time"].endswith("+00:00")


def test_the_limit_and_offset_are_bounded(client):
    for _ in range(3):
        client.put("/api/teams", json={"teams": []})
    payload = client.get("/api/audit?limit=2&offset=1").get_json()
    assert len(payload["entries"]) == 2
    assert payload["page"]["total"] == 3
    assert payload["page"]["offset"] == 1


def test_other_callers_cannot_read_the_log(client):
    assert client.get("/api/audit", environ_base=REMOTE).status_code == 403
    assert client.get("/api/audit.csv", environ_base=REMOTE).status_code == 403
    assert client.get("/api/audit.json", environ_base=REMOTE).status_code == 403


def test_filter_by_actor_action_target_and_time_range(client):
    _record(at=100, actor="github:octocat")
    _record(at=200, actor="github:octocat", action="scan.execute", target="application:app-1")
    _record(at=300, actor="github:other", target="application:app-2")
    response = client.get(
        "/api/audit.json?actor=octocat&action=scan.execute&target=app-1"
        "&from=1970-01-01T00:03:00Z&to=1970-01-01T00:04:00Z"
    )
    payload = response.get_json()
    assert payload["page"]["total"] == 1
    assert payload["entries"][0]["at"] == 200
    assert payload["filters"]["actor"] == "octocat"


def test_allow_listed_before_after_metadata_excludes_unapproved_fields(client):
    from flask import g
    from backend.route_audit import _safe_metadata

    with client.application.test_request_context("/api/applications/app-1/findings/f-1/workflow"):
        g.audit_metadata = {
            "before": {"status": "open", "owner": "team-a", "secret": "must-not-appear"},
            "after": {"status": "resolved", "due_date": "2026-12-31", "token": "must-not-appear"},
        }
        metadata = _safe_metadata()
    assert metadata["changes"]["before"]["status"] == "open"
    assert metadata["changes"]["after"]["status"] == "resolved"
    assert "secret" not in json.dumps(metadata) and "token" not in json.dumps(metadata)


def test_invalid_time_filters_return_a_safe_client_error(client):
    response = client.get("/api/audit?from=not-a-timestamp")
    assert response.status_code == 400
    assert "ISO-8601" in response.get_json()["error"]


def test_json_export_includes_schema_version_and_integrity(client):
    _record()
    response = client.get("/api/audit.json")
    payload = response.get_json()
    canonical = json.dumps(payload["entries"], sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    assert payload["schema"] == "secguard.audit.v1"
    assert payload["integrity"]["algorithm"] == "SHA-256"
    assert payload["integrity"]["digest"] == hashlib.sha256(canonical.encode()).hexdigest()


def test_export_requests_are_themselves_audited(client):
    client.get("/api/audit.json")
    event = _entries()[0]
    assert event["action"] == "audit.export.json"
    assert event["target"] == "audit-log"


def test_csv_export_neutralises_formulas_and_exposes_integrity(client):
    audit.record({
        "at": 0.0, "actor": " =HYPERLINK(1)", "action": "report.export",
        "target": "portfolio", "method": "POST", "path": "/api/x", "status": 200,
        "outcome": "success", "address": "::1", "request_id": "csv-1", "metadata": {},
    })
    response = client.get("/api/audit.csv")
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
    assert response.mimetype == "text/csv"
    assert response.headers["X-SecGuard-Audit-Schema"] == "secguard.audit.v1"
    assert len(response.headers["X-SecGuard-Audit-SHA256"]) == 64
    assert rows[0] == list(audit.FIELDS[1:])[:0] + [
        "time", "actor", "action", "target", "method", "path", "status",
        "outcome", "request_id", "metadata",
    ]
    assert rows[1][1] == "' =HYPERLINK(1)"


def test_a_failed_audit_write_does_not_fail_the_request(client, monkeypatch, caplog):
    def broken(entry):
        raise OSError("disk full")
    monkeypatch.setattr(audit, "record", broken)
    response = client.put("/api/teams", json={"teams": []})
    assert response.status_code == 200
    assert "OSError" in caplog.text


def test_corrupt_lines_are_skipped(client):
    _record()
    with audit.AUDIT_FILE.open("a") as handle:
        handle.write("{not json\n[]\n")
    assert len(_entries()) == 1


def test_postgres_entries_are_inserted_and_read_back(monkeypatch):
    rows = []

    class Cursor:
        def execute(self, sql, params=()):
            self.sql = sql
            if sql.lstrip().startswith("INSERT INTO audit_log"):
                rows.append(params)

        def fetchone(self):
            return (len(rows),)

        def fetchall(self):
            return list(reversed(rows))

    @contextmanager
    def connection(init=None):
        assert init is audit._init_schema
        class Connection:
            @contextmanager
            def cursor(self):
                yield Cursor()
        yield Connection()

    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connection", connection)
    _record(at=5.0, actor="github:octocat")
    assert rows[0][0:10] == (
        5.0, "github:octocat", "scan.execute", "application:app-1", "POST",
        "/api/scan", 200, "success", "127.0.0.1", "req-test",
    )
    assert audit.recent(10)[0]["actor"] == "github:octocat"


def test_unrouted_paths_are_not_stored(client):
    client.post("/api/token=abc123/nothing-here")
    assert audit.recent(1)[0]["path"] == "(no matching route)"


def test_file_reads_keep_only_the_newest_entries(monkeypatch):
    for index in range(5):
        _record(at=float(index))
    assert [entry["at"] for entry in audit.recent(2)] == [4.0, 3.0]


def test_an_unwritable_audit_store_is_not_ready(client, monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    monkeypatch.setattr(audit, "AUDIT_FILE", blocker / "audit" / "audit.jsonl")
    assert client.get("/api/health/ready").status_code == 503


def test_an_audit_file_that_cannot_be_appended_is_not_ready(client):
    audit.AUDIT_FILE.mkdir(parents=True)
    assert client.get("/api/health/ready").status_code == 503
