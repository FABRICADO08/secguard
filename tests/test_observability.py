import json
import logging
import sys
import types

from backend.config import observability, settings


def test_every_response_gets_a_request_id(client):
    first = client.get("/api/health").headers["X-Request-ID"]
    second = client.get("/api/health").headers["X-Request-ID"]

    assert len(first) == 32 and first != second


def test_a_plain_caller_id_is_kept_and_a_forged_one_replaced(client):
    assert client.get("/api/health", headers={"X-Request-ID": "trace-42"}).headers["X-Request-ID"] == "trace-42"

    forged = client.get("/api/health", headers={"X-Request-ID": "bad id; level=ERROR"}).headers["X-Request-ID"]
    assert forged != "bad id; level=ERROR" and len(forged) == 32


def test_each_request_logs_one_access_line(client, caplog):
    caplog.set_level(logging.INFO, logger="secguard.request")

    response = client.get("/api/teams", headers={"X-Request-ID": "abc"})

    (record,) = [record for record in caplog.records if record.name == "secguard.request"]
    assert (record.method, record.path, record.status) == ("GET", "/api/teams", response.status_code)
    assert record.duration_ms >= 0


def test_health_checks_are_quiet(client, caplog):
    caplog.set_level(logging.INFO, logger="secguard.request")

    client.get("/api/health/ready")

    assert not [record for record in caplog.records if record.name == "secguard.request"]


def test_a_failing_health_check_is_logged(client, monkeypatch, caplog):
    from backend import route_frontend

    monkeypatch.setattr(route_frontend, "_storage_ready", lambda: False)
    caplog.set_level(logging.INFO, logger="secguard.request")

    client.get("/api/health/ready")

    (record,) = [record for record in caplog.records if record.name == "secguard.request"]
    assert record.status == 503


def test_json_lines_carry_the_request_id_and_exception(client):
    from backend.app import app

    formatter = observability.JsonFormatter()
    with app.test_request_context("/"):
        observability._start_request()
        try:
            raise ValueError("boom")
        except ValueError:
            record = logging.LogRecord("secguard.test", logging.ERROR, __file__, 1, "failed %s", ("x",),
                                       sys.exc_info())
        observability.RequestIdFilter().filter(record)
        entry = json.loads(formatter.format(record))

    assert entry["message"] == "failed x" and entry["level"] == "ERROR"
    assert entry["request_id"] == record.request_id and len(entry["request_id"]) == 32
    assert entry["exception"] == "ValueError" and "boom" in entry["stack"]


def test_configuring_twice_keeps_one_handler(monkeypatch):
    monkeypatch.setattr(settings, "LOG_FORMAT", "json")

    observability.configure_logging()
    observability.configure_logging()

    ours = [handler for handler in logging.getLogger().handlers if handler.get_name() == "secguard"]
    assert len(ours) == 1 and isinstance(ours[0].formatter, observability.JsonFormatter)


def test_application_insights_is_configured_when_available(monkeypatch):
    calls = []
    module = types.ModuleType("azure.monitor.opentelemetry")
    module.configure_azure_monitor = lambda **kwargs: calls.append(kwargs)
    monkeypatch.setitem(sys.modules, "azure.monitor.opentelemetry", module)
    monkeypatch.setattr(settings, "APPLICATIONINSIGHTS_CONNECTION_STRING", "InstrumentationKey=k")

    observability._configure_application_insights()

    assert calls == [{"connection_string": "InstrumentationKey=k"}]


def test_a_missing_exporter_only_warns(monkeypatch, caplog):
    monkeypatch.setitem(sys.modules, "azure.monitor.opentelemetry", None)
    monkeypatch.setattr(settings, "APPLICATIONINSIGHTS_CONNECTION_STRING", "InstrumentationKey=k")

    observability._configure_application_insights()

    assert "azure-monitor-opentelemetry is not installed" in caplog.text


def test_scan_metrics_use_bounded_dimensions_and_classify_failures(client, monkeypatch):
    class Instrument:
        def __init__(self):
            self.calls = []

        def add(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

        def record(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

    requests = Instrument()
    request_duration = Instrument()
    scans = Instrument()
    scan_duration = Instrument()
    monkeypatch.setattr(observability, "_metric_instruments", lambda: {
        "requests": requests,
        "request_duration": request_duration,
        "scans": scans,
        "scan_duration": scan_duration,
    })

    response = client.post("/api/discover", json={})
    assert response.status_code == 400
    assert requests.calls[0][1]["http.route"] == "/api/discover"
    assert scans.calls[0][1] == {"scan.type": "url", "scan.outcome": "failure"}
    assert scan_duration.calls[0][1]["scan.type"] == "url"


def test_repository_dispatch_is_not_counted_as_scan_success():
    assert observability._SCAN_ENDPOINTS["trigger_repository_scan"] == "repository_dispatch"


def test_access_logs_use_route_templates_not_private_resource_identifiers(client, caplog):
    caplog.set_level(logging.INFO, logger="secguard.request")

    client.get("/api/repositories/acme-private/customer-payments/scan-status")

    record = [item for item in caplog.records if item.name == "secguard.request"][-1]
    assert record.path == "/api/repositories/<owner>/<name>/scan-status"
    assert "acme-private" not in record.path
    assert "customer-payments" not in record.path


def test_unmatched_route_logs_a_constant_label_not_the_requested_path(client, caplog):
    caplog.set_level(logging.INFO, logger="secguard.request")

    client.get("/private-customer-path/secret-resource-id")

    record = [item for item in caplog.records if item.name == "secguard.request"][-1]
    assert record.path == "unmatched"
    assert "private-customer-path" not in record.path


def test_scan_lifecycle_metrics_distinguish_partial_and_record_repository_duration():
    class Instrument:
        def __init__(self):
            self.calls = []

        def add(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

        def record(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

    scans = Instrument()
    durations = Instrument()
    observability._record_scan_metrics(
        {"scans": scans, "scan_duration": durations},
        9.0,
        201,
        "ingest_repository_scan",
        "partial",
        1234,
    )

    assert scans.calls == [(1, {"scan.type": "repository", "scan.outcome": "partial"})]
    assert durations.calls == [(1234, {"scan.type": "repository", "scan.outcome": "partial"})]


def test_scan_outcome_uses_terminal_report_state_and_keeps_dispatch_accepted():
    assert observability._scan_outcome("ingest_repository_scan", 201, "completed") == "completed"
    assert observability._scan_outcome("ingest_repository_scan", 201, "partial") == "partial"
    assert observability._scan_outcome("analyze_mendix_model", 200, "partial") == "partial"
    assert observability._scan_outcome("trigger_repository_scan", 202, "completed") == "accepted"
    assert observability._scan_outcome("ingest_repository_scan", 400, "completed") == "failure"


def test_scan_outcome_keeps_empty_scheduled_runs_out_of_failure_counts():
    assert observability._scan_outcome("run_scheduled_url_targets", 200, "skipped") == "skipped"



def test_json_telemetry_redacts_credentials_from_messages_and_exception_stacks():
    formatter = observability.JsonFormatter()
    try:
        raise ValueError("request failed token=exception-secret")
    except ValueError:
        record = logging.LogRecord(
            "secguard.test", logging.ERROR, __file__, 1,
            'Authorization: Bearer bearer-secret client_secret=message-secret "token": "json-secret"',
            (), sys.exc_info(),
        )
    entry = json.loads(formatter.format(record))

    rendered = json.dumps(entry)
    for secret in ("bearer-secret", "message-secret", "json-secret", "exception-secret"):
        assert secret not in rendered
    assert "[REDACTED]" in rendered


def test_plain_telemetry_formatter_redacts_passwords_and_url_credentials():
    formatter = observability.RedactingFormatter("%(message)s")
    record = logging.LogRecord(
        "secguard.test", logging.INFO, __file__, 1,
        "password=plain-secret https://user:pass-secret@example.test/path",
        (), None,
    )

    rendered = formatter.format(record)

    assert "plain-secret" not in rendered
    assert "pass-secret" not in rendered
    assert "[REDACTED]" in rendered


def test_telemetry_redacts_contact_and_identity_fields():
    formatter = observability.RedactingFormatter("%(message)s")
    record = logging.LogRecord(
        "secguard.test", logging.INFO, __file__, 1,
        "Contact alice@example.com email=bob@example.com phone=+27821234567 user_id=account-123",
        (), None,
    )

    rendered = formatter.format(record)

    for sensitive in ("alice@example.com", "bob@example.com", "+27821234567", "account-123"):
        assert sensitive not in rendered
    assert "[REDACTED_EMAIL]" in rendered
    assert "[REDACTED]" in rendered



def test_background_job_metrics_use_bounded_dimensions(monkeypatch):
    class Counter:
        def __init__(self):
            self.calls = []

        def add(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

    class Histogram:
        def __init__(self):
            self.calls = []

        def record(self, value, attributes=None):
            self.calls.append((value, attributes or {}))

    jobs = Counter()
    duration = Histogram()
    monkeypatch.setattr(observability, "_metric_instruments", lambda: {
        "background_jobs": jobs,
        "background_job_duration": duration,
    })

    observability.record_background_job_event("ticket_sync", "started")
    observability.record_background_job_event("ticket_sync", "partial", 125)
    observability.record_background_job_event("customer-repository-name", "completed", 500)
    observability.record_background_job_event("ticket_sync", "unknown", 500)

    assert [item[1] for item in jobs.calls] == [
        {"job.type": "ticket_sync", "job.event": "started"},
        {"job.type": "ticket_sync", "job.event": "partial"},
    ]
    assert duration.calls == [
        (125, {"job.type": "ticket_sync", "job.outcome": "partial"})
    ]



def test_background_job_lifecycle_logs_carry_validated_correlation_ids(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="secguard.jobs")
    monkeypatch.setattr(observability, "_metric_instruments", lambda: None)

    observability.record_background_job_event(
        "scan_worker", "started", job_id="job-123", origin_request_id="request-456"
    )
    observability.record_background_job_event(
        "scan_worker", "completed", 250, job_id="bad id", origin_request_id="request-456"
    )

    records = [item for item in caplog.records if item.name == "secguard.jobs"]
    assert len(records) == 2
    assert records[0].job_id == "job-123"
    assert records[0].origin_request_id == "request-456"
    assert records[0].job_type == "scan_worker"
    assert records[0].job_status == "started"
    assert not hasattr(records[1], "job_id")
    assert records[1].origin_request_id == "request-456"
