import re
import smtplib
from datetime import datetime, timedelta, timezone

import pytest

from backend.config import settings
from backend.notifications import alerts, channels
from backend.notifications.channels import Message
from backend.reports.__main__ import main as reports_main
from backend.reports.digest import digest_message, digest_rows
from backend.reports.documents import application_report, portfolio_report
from backend.reports.pdf import Document
from backend.repository.scanner import scan_repository as _scan_repository


def scan_repository(*args, **kwargs):
    # These synthetic fixtures have no Git history; explicitly request history
    # analysis so the test asserts the intended scanner result, not an opt-out.
    kwargs.setdefault("secret_history", True)
    return _scan_repository(*args, **kwargs)
from backend.storage.scans import load_application, save_application
from tests import test_github_auth as auth_tests

github = auth_tests.github
client = auth_tests.client

VULNERABLE = "def handler(user, cursor):\n    cursor.execute(f\"SELECT * FROM users WHERE name = '{user}'\")\n"


@pytest.fixture(autouse=True)
def no_channels(monkeypatch):
    for name in ("SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL", "SMTP_HOST", "PUBLIC_URL"):
        monkeypatch.setattr(settings, name, "")
    monkeypatch.setattr(settings, "ALERT_EMAILS", ())
    monkeypatch.setattr(settings, "ALERT_MIN_SEVERITY", "critical")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")


def ingest(client, tmp_path, name, source, folder):
    root = tmp_path / folder
    root.mkdir()
    (root / "app.py").write_text(source)
    response = client.post("/api/repository/scans", json=scan_repository(root, {"name": name}))
    assert response.status_code == 201, response.get_json()
    return response.get_json()["application_id"]


def test_pdf_is_well_formed_and_paginates():
    document = Document("Report (draft)")
    document.heading("Title \\ (one) – ✓")
    document.table(["A", "B"], [[f"row {index}", "x" * 300] for index in range(80)], [0.5, 0.5])
    content = document.render()
    assert content.startswith(b"%PDF-1.4") and content.endswith(b"%%EOF\n")
    assert b"/Count 2" in content
    assert b"(Title \\\\ \\(one\\) \x96 ?)" in content
    xref = int(re.search(rb"startxref\n(\d+)", content).group(1))
    offsets = re.findall(rb"(\d{10}) 00000 n", content[xref:])
    for number, offset in enumerate(offsets, start=1):
        assert content[int(offset):].startswith(f"{number} 0 obj".encode())


def test_application_and_portfolio_pdf_downloads(client, tmp_path):
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "api")
    application = load_application(application_id)
    application["repository"]["license_policy"] = {
        "violations": 1, "review_required": 2, "exceptions": 1,
        "observed_at": "2026-12-07T00:00:00Z",
    }
    save_application(application)
    client.put("/api/repositories/acme/api/name", json={"name": "Customer Portal"})
    response = client.get(f"/api/applications/{application_id}/report.pdf")
    portfolio = client.get("/api/reports/portfolio.pdf")
    assert all((
        response.status_code == 200,
        response.mimetype == "application/pdf",
        'filename="Customer_Portal-secguard-report.pdf"' in response.headers["Content-Disposition"],
        b"(Customer Portal)" in response.data,
        b"SQL injection" in response.data,
        b"Policy violations" in response.data,
        b"Review required" in response.data,
        client.get("/api/applications/missing/report.pdf").status_code == 404,
        portfolio.status_code == 200,
        b"(Customer Portal)" in portfolio.data,
        b"Licence policy violations" in portfolio.data,
    ))


def test_pdf_reports_follow_github_access(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "client")
    application_id = auth_tests.ingest(client, tmp_path, "octo/hidden")
    assert client.get("/api/reports/portfolio.pdf").status_code == 401
    assert client.get(f"/api/applications/{application_id}/report.pdf").status_code == 404
    auth_tests.sign_in(client)
    assert client.get("/api/reports/portfolio.pdf").status_code == 200
    assert client.get(f"/api/applications/{application_id}/report.pdf").status_code == 200


def test_scan_adding_a_finding_sends_an_alert(client, tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_dispatch", sent.append)
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://secguard.example")
    monkeypatch.setattr(settings, "ALERT_MIN_SEVERITY", "high")
    ingest(client, tmp_path, "acme/api", "def main():\n    return 1\n", "clean")
    assert sent == []
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "vulnerable")
    assert len(sent) == 1
    assert sent[0].title == "SecGuard: new high or worse finding in api"
    assert "since the previous scan" in sent[0].lines[0] and "SQL injection" in sent[0].lines[1]
    assert sent[0].link.endswith(f"application={application_id}")
    ingest(client, tmp_path, "acme/api", VULNERABLE, "unchanged")
    assert len(sent) == 1


def test_notification_processing_failure_does_not_fail_repository_scan(client, tmp_path, monkeypatch):
    monkeypatch.setattr("backend.route_repositories.alerts.enabled", lambda: True)

    def fail_notification(*args, **kwargs):
        raise RuntimeError("provider queue unavailable")

    monkeypatch.setattr("backend.route_repositories.alerts.notify_new_findings", fail_notification)
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "notification-failure")
    assert application_id


def test_no_alert_below_the_threshold_or_without_channels(client, tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_dispatch", sent.append)
    ingest(client, tmp_path, "acme/api", VULNERABLE, "unconfigured")
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    ingest(client, tmp_path, "acme/web", VULNERABLE, "critical-only")
    assert sent == []
    monkeypatch.setattr(settings, "ALERT_MIN_SEVERITY", "bogus")
    assert alerts.threshold() == "critical"


def test_first_scan_alert_lists_findings_and_caps_the_list():
    findings = [{"rule_id": "R", "severity": "critical", "title": f"T{index}", "location": f"a{index}.py:1"} for index in range(12)]
    message = alerts.new_findings_message("Portal", "id", None, findings)
    assert "12 new critical findings in its first scan" in message.lines[0]
    assert message.lines[-1] == "...and 2 more." and message.link == ""


def test_finding_alerts_never_include_source_evidence_or_paths():
    finding = {
        "rule_id": "REPO-SEC-001",
        "severity": "critical",
        "title": "password=super-secret-value",
        "location": "src/config.py?token=private-value",
    }
    message = alerts.new_findings_message("Portal", "id", None, [finding])
    payload = "\\n".join(message.lines)
    assert "REPO-SEC-001" in payload
    assert "[REDACTED]" in payload
    assert "super-secret-value" not in payload
    assert "private-value" not in payload
    assert "src/config.py" not in payload


class FakeResponse:
    def raise_for_status(self):
        return None


def test_channels_post_slack_and_teams_and_refuse_plain_http(monkeypatch):
    posts = []
    monkeypatch.setattr(channels.requests, "post", lambda url, **kwargs: posts.append((url, kwargs)) or FakeResponse())
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setattr(settings, "TEAMS_WEBHOOK_URL", "http://teams.test/y")
    results = channels.send(Message("Title", ["line"], "https://secguard.example/a"))
    assert results == {"slack": "sent", "teams": "failed (ValueError)"}
    assert posts[0][1]["json"]["text"] == "*Title*\nline\n<https://secguard.example/a|Open in SecGuard>"
    assert posts[0][1]["allow_redirects"] is False and posts[0][1]["timeout"] == channels.TIMEOUT
    monkeypatch.setattr(settings, "TEAMS_WEBHOOK_URL", "https://teams.test/y")
    channels.send(Message("Title", ["line"]))
    card = posts[-1][1]["json"]["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and card["body"][0]["text"] == "Title"


def test_email_channel_uses_starttls_and_login(monkeypatch):
    events = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            events.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self):
            events.append(("starttls",))

        def login(self, user, password):
            events.append(("login", user))

        def send_message(self, email):
            events.append(("send", email["To"], email["Subject"]))

    monkeypatch.setattr(channels.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.test")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr(settings, "SMTP_USERNAME", "bot")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "pw")
    monkeypatch.setattr(settings, "SMTP_FROM", "bot@test")
    monkeypatch.setattr(settings, "ALERT_EMAILS", ("a@test", "b@test"))
    assert channels.send(Message("Subject", ["body"])) == {"email": "sent"}
    assert events == [("connect", "smtp.test", 587), ("starttls",), ("login", "bot"), ("send", "a@test, b@test", "Subject")]

    def refuse(*args, **kwargs):
        raise smtplib.SMTPConnectError(421, "busy")

    monkeypatch.setattr(channels.smtplib, "SMTP", refuse)
    assert channels.send(Message("Subject")) == {"email": "failed (SMTPConnectError)"}


def test_alert_and_digest_endpoints_are_admin_only(client, tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr("backend.route_reports.send", lambda message: sent.append(message) or {"slack": "sent"})
    assert client.post("/api/alerts/test").status_code == 409
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    data = client.get("/api/alerts").get_json()
    assert data["channels"] == {"slack": True, "teams": False, "email": False} and data["can_edit"] is True
    assert client.post("/api/alerts/test").get_json() == {"success": True, "results": {"slack": "sent"}}
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    assert client.post("/api/alerts/test").status_code == 403
    assert client.post("/api/reports/digest").status_code == 403
    assert client.get("/api/alerts").get_json()["can_edit"] is False


def test_admin_sends_the_digest_through_the_durable_queue(client, tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "backend.route_reports.notification_service.enqueue_event",
        lambda event_type, message, **kwargs: sent.append((event_type, message, kwargs)) or 1,
    )
    monkeypatch.setattr(
        "backend.route_reports.notification_service.drain_pending",
        lambda **kwargs: {"sent": 1, "retry": 0, "dead": 0, "suppressed": 0, "deferred": 0},
    )
    ingest(client, tmp_path, "acme/api", VULNERABLE, "api")
    response = client.post("/api/reports/digest")
    assert response.status_code == 202
    assert response.get_json()["queued_deliveries"] == 1
    assert sent[-1][0] == "weekly_digest" and sent[-1][1].title == "SecGuard weekly digest"
    assert any(line.startswith("- api:") for line in sent[-1][1].lines)


def test_digest_counts_findings_added_this_week(client, tmp_path):
    old_id = ingest(client, tmp_path, "acme/api", "def main():\n    return 1\n", "old")
    record = load_application(old_id)
    record["updated_at"] = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    save_application(record)
    ingest(client, tmp_path, "acme/api", VULNERABLE, "new")
    ingest(client, tmp_path, "acme/web", VULNERABLE, "web")
    rows = {row["name"]: row for row in digest_rows()}
    assert rows["api"]["new_high"] == 1 and rows["api"]["new_critical"] == 0
    assert rows["web"]["new_high"] == 1
    message = digest_message(list(rows.values()))
    assert "new this week: 0 critical, 2 high" in message.lines[1]
    assert digest_message([]).lines[-1] == "No applications have been scanned yet."


def test_digest_cli_dry_run_and_unconfigured(client, capsys):
    assert reports_main(["digest", "--dry-run"]) == 0
    assert "SecGuard weekly digest" in capsys.readouterr().out
    assert reports_main(["digest"]) == 2


def test_digest_without_a_scan_inside_or_before_the_week(client, tmp_path):
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "api")
    record = load_application(application_id)
    record["updated_at"] = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    save_application(record)
    assert digest_rows()[0]["new_high"] == 0


def test_failed_manual_digest_remains_queued_for_retry(client, monkeypatch):
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setattr(
        "backend.route_reports.notification_service.enqueue_event",
        lambda *args, **kwargs: 1,
    )
    monkeypatch.setattr(
        "backend.route_reports.notification_service.drain_pending",
        lambda **kwargs: {"sent": 0, "retry": 1, "dead": 0, "suppressed": 0, "deferred": 0},
    )
    response = client.post("/api/reports/digest")
    assert response.status_code == 202
    assert response.get_json()["deliveries"]["retry"] == 1

def test_notification_preferences_and_delivery_status_endpoints(client, monkeypatch):
    monkeypatch.setattr("backend.route_reports.notification_service.preferences", lambda: service_preferences())
    monkeypatch.setattr(
        "backend.route_reports.notification_service.update_preferences",
        lambda payload: (payload, ""),
    )
    monkeypatch.setattr(
        "backend.route_reports.notification_service.delivery_status",
        lambda limit: [{"event_type": "scan_failure", "channel": "slack", "status": "retry", "attempts": 2}],
    )
    response = client.get("/api/notifications/preferences")
    assert response.status_code == 200
    assert response.get_json()["preferences"]["digest_frequency"] == "weekly"

    update = client.put("/api/notifications/preferences", json={"digest_frequency": "daily"})
    assert update.status_code == 200
    assert update.get_json()["preferences"]["digest_frequency"] == "daily"
    history = client.get("/api/notifications/deliveries?limit=10")
    assert history.status_code == 200
    assert history.get_json()["deliveries"][0]["status"] == "retry"


def service_preferences():
    from backend.notifications.service import DEFAULT_PREFERENCES

    return {
        **DEFAULT_PREFERENCES,
        "events": dict(DEFAULT_PREFERENCES["events"]),
        "channels": dict(DEFAULT_PREFERENCES["channels"]),
    }


def test_notification_test_and_worker_endpoints(client, monkeypatch):
    monkeypatch.setattr(
        "backend.route_reports.notification_service.send_test",
        lambda channel=None: {"slack": "sent"},
    )
    response = client.post("/api/notifications/test", json={"channel": "slack"})
    assert response.status_code == 200
    assert response.get_json()["results"] == {"slack": "sent"}

    monkeypatch.setattr("backend.route_reports.request_is_authorized", lambda scope: False)
    assert client.post("/api/notifications/worker").status_code == 401
    monkeypatch.setattr("backend.route_reports.request_is_authorized", lambda scope: True)
    monkeypatch.setattr(
        "backend.route_reports.notification_service.process_worker",
        lambda: {"digest_queued": 1, "overdue_queued": 0, "deliveries": {"sent": 1}},
    )
    worker = client.post("/api/notifications/worker")
    assert worker.status_code == 200
    assert worker.get_json()["digest_queued"] == 1


def test_trusted_github_scan_failure_is_queued_without_logs_or_secrets(client, monkeypatch):
    monkeypatch.setattr(
        "backend.route_reports.github_oidc.request_claims",
        lambda: {
            "repository": "acme/api",
            "run_id": "12345",
            "run_attempt": "2",
            "run_number": "99",
        },
    )
    captured = {}
    monkeypatch.setattr(
        "backend.route_reports.notification_service.enqueue_event",
        lambda event_type, message, **kwargs: captured.update({
            "event_type": event_type,
            "message": message,
            **kwargs,
        }) or 2,
    )
    response = client.post("/api/notifications/scan-failure", json={})
    assert response.status_code == 202
    assert captured["event_type"] == "scan_failure"
    assert "12345" in captured["message"].link
    assert "SECGUARD_API_TOKEN" not in str(captured["message"].lines)




def _assert_pdf_response(response):
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"


def _assert_pdf_contains(content, *fragments):
    for fragment in fragments:
        assert fragment in content


def _assert_pdf_excludes(content, *fragments):
    for fragment in fragments:
        assert fragment not in content


def test_portfolio_pdf_uses_dashboard_filters_period_search_and_freshness(client, tmp_path):
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "filtered-api")
    application = load_application(application_id)
    application["repository"]["health"] = {
        "overall": {"score": 88, "grade": "A"},
        "security": {"score": 82, "grade": "B"},
        "open_source": {"score": 91, "grade": "A"},
        "maintainability": {"score": 86, "grade": "A"},
    }
    save_application(application)
    ingest(client, tmp_path, "acme/web", "def main():\n    return 1\n", "filtered-web")

    attention = client.get("/api/reports/portfolio.pdf?filter=attention&months=3")
    clean = client.get("/api/reports/portfolio.pdf?filter=clean&months=3")
    searched = client.get("/api/reports/portfolio.pdf?filter=all&search=api&months=6")

    _assert_pdf_response(attention)
    _assert_pdf_contains(
        attention.data, b"(api)", b"attention", b"Period: last 3 months",
        b"Data freshness:", b"Monthly severity posture", b"Monthly severity deltas", b"88/100",
    )
    _assert_pdf_excludes(attention.data, b"(web)")
    _assert_pdf_response(clean)
    _assert_pdf_contains(clean.data, b"(web)")
    _assert_pdf_excludes(clean.data, b"(api)")
    _assert_pdf_response(searched)
    _assert_pdf_contains(searched.data, b"(api)")
    _assert_pdf_excludes(searched.data, b"(web)")
    assert client.get("/api/reports/portfolio.pdf?filter=unknown").status_code == 400
    assert client.get("/api/reports/portfolio.pdf?months=5").status_code == 400


def test_portfolio_pdf_includes_ownership_and_sanitized_material_risks(client, tmp_path, monkeypatch):
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "executive-report")
    monkeypatch.setattr(
        "backend.route_reports.team_store.load",
        lambda: [{
            "id": "team-platform",
            "name": "Platform",
            "business_unit": "Digital",
            "owner": "anelegit",
            "applications": ["acme/api"],
        }],
    )
    monkeypatch.setattr(
        "backend.route_reports.load_findings_many",
        lambda identifiers: {
            application_id: [{
                "severity": "critical",
                "title": "password=super-secret-value",
                "rule_id": "REPO-SEC-001",
                "evidence": "do-not-export-this-evidence",
                "location": "src/config.py",
            }]
        },
    )
    response = client.get("/api/reports/portfolio.pdf")
    _assert_pdf_response(response)
    _assert_pdf_contains(
        response.data,
        b"Management actions",
        b"Material risks",
        b"Accountable ownership",
        b"Platform",
        b"Digital",
        b"anelegit",
        b"CRITICAL",
        b"REPO-SEC-001",
        b"[REDACTED]",
    )
    _assert_pdf_excludes(
        response.data,
        b"super-secret-value",
        b"do-not-export-this-evidence",
        b"src/config.py",
    )


def test_digest_groups_by_team_and_links_to_application_records(client, tmp_path, monkeypatch):
    application_id = ingest(client, tmp_path, "acme/api", VULNERABLE, "digest-deep-link")
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://secguard.example/")
    monkeypatch.setattr(
        "backend.reports.digest.team_store.load",
        lambda: [{
            "name": "Platform",
            "business_unit": "Digital",
            "owner": "anelegit",
            "applications": ["acme/api"],
        }],
    )
    rows = digest_rows()
    assert rows[0]["application_id"] == application_id
    assert rows[0]["teams"] == [{
        "name": "Platform",
        "business_unit": "Digital",
        "owner": "anelegit",
    }]
    message = digest_message(rows)
    assert any(line.startswith("Platform · Digital · owner anelegit") for line in message.lines)
    assert any(
        f"application={application_id}" in line
        and "Open: https://secguard.example/application-health.html" in line
        for line in message.lines
    )
    assert message.link == "https://secguard.example/dashboard.html"


def test_executive_portfolio_report_paginates_for_large_portfolios():
    rows = []
    for index in range(45):
        rows.append({
            "name": f"service-{index:02d}",
            "scan": {
                "severity_counts": {"critical": index % 3, "high": index % 5, "medium": 2, "low": 1},
                "health": {"overall": {"score": 90 - index % 20, "grade": "A"}},
                "risk_score": 10 + index,
                "status": "complete",
                "scan_date": "2026-12-10T12:00:00Z",
                "activity": {"new": index % 2, "resolved": 0},
                "license_policy": {"violations": 0},
            },
            "objectives": {"met": index % 2 == 0, "results": [{"met": index % 2 == 0}]},
            "ownership": [{
                "team": "Platform",
                "business_unit": "Digital",
                "owner": "anelegit",
            }],
        })
    content = portfolio_report(
        rows,
        context={
            "generated_at": "2026-12-11 12:00 UTC",
            "period_months": 12,
            "filter": "all",
            "freshness": "2026-12-10",
        },
        trend=[{
            "month": f"2026-{month:02d}",
            "scans": 45,
            "new": 2,
            "existing": 4,
            "regressed": 1,
            "resolved": 1,
            "partial_scans": 0,
            "systems_with_severity_history": 45,
            "severity_counts": {"critical": 3, "high": 8, "medium": 12, "low": 4, "informational": 0},
            "severity_deltas": {"critical": 1, "high": 0, "medium": -1, "low": 0, "informational": 0},
        } for month in range(1, 7)],
        material_risks=[{
            "system": "service-00",
            "severity": "critical",
            "title": "SQL injection",
            "rule_id": "REPO-SEC-001",
        }],
    )
    assert content.startswith(b"%PDF-1.4") and content.endswith(b"%%EOF\n")
    assert b"Management actions" in content
    assert b"Material risks" in content
    assert b"Accountable ownership" in content
    assert b"service-44" in content
    assert re.search(rb"/Count [2-9][0-9]*", content)


def test_team_pdf_ownership_does_not_disclose_other_team_assignments(client, tmp_path, monkeypatch):
    ingest(client, tmp_path, "acme/api", VULNERABLE, "team-ownership-scope")
    monkeypatch.setattr(
        "backend.route_reports.team_store.load",
        lambda: [
            {
                "id": "team-platform",
                "name": "Platform",
                "business_unit": "Digital",
                "owner": "platform-owner",
                "applications": ["acme/api"],
            },
            {
                "id": "team-security",
                "name": "Restricted Team",
                "business_unit": "Restricted BU",
                "owner": "restricted-owner",
                "applications": ["acme/api"],
            },
        ],
    )
    response = client.get("/api/reports/portfolio.pdf?team=team-platform")
    _assert_pdf_response(response)
    _assert_pdf_contains(response.data, b"Platform", b"platform-owner")
    _assert_pdf_excludes(response.data, b"Restricted Team", b"restricted-owner", b"Restricted BU")


def _low_code_pdf_application():
    return {
        "name": "Customer Platform",
        "platform": "Mendix",
        "requested_url": "mendix-model://CustomerApp.mpr",
        "final_url": "mendix-model://CustomerApp.mpr",
        "updated_at": "2026-12-14T00:00:00+00:00",
        "security": {
            "severity_counts": {"high": 1},
            "findings": [],
            "recommendations": [{
                "rule_id": "MXSEC-201",
                "title": "Microflow bypasses entity access",
                "action": "Enable entity access or enforce least-privilege object-level authorization.",
                "recommendation": "Enable entity access or enforce least-privilege object-level authorization.",
                "priority": "P1",
                "verification_step": {
                    "step": "Invoke the affected microflow as each allowed module role and test unauthorized records.",
                    "expected_result": "Unauthorized records cannot be read or changed.",
                },
            }],
        },
        "repository": {},
        "health": {
            "low_code": {
                "score_version": "low-code-health/1",
                "platform": "Mendix",
                "comparison_group": "mendix:10.24.1",
                "score": 72,
                "status": "partial",
                "grade": "C",
                "formula": "Weighted score from model evidence.",
                "dimensions": {
                    "model_security": {"score": 80, "status": "measured"},
                    "model_coverage": {"score": 50, "status": "partial"},
                },
                "limitations": ["Some model areas are inventory only."],
                "comparison": {"allowed": False},
            }
        },
    }


def test_application_pdf_includes_low_code_health_remediation_and_verification():
    pdf = application_report("Customer Platform", _low_code_pdf_application(), {})

    assert pdf.startswith(b"%PDF-1.4")
    assert b"Low-code model health" in pdf
    assert b"72/100" in pdf
    assert b"Platform remediation and verification" in pdf
    assert b"MXSEC-201" in pdf
    assert b"Unauthorized records cannot be read or changed." in pdf


def _assert_evidence_http_errors(client, application_id):
    assert client.get("/api/applications/missing-evidence/evidence.zip").status_code == 404
    assert client.get(f"/api/applications/{application_id}/evidence.zip?from=not-a-date").status_code == 400
    reversed_window = "?from=2026-12-15T00:00:00Z&to=2026-12-14T00:00:00Z"
    assert client.get(f"/api/applications/{application_id}/evidence.zip{reversed_window}").status_code == 400


def test_application_evidence_export_is_scoped_and_integrity_verifiable(client, tmp_path):
    import hashlib
    import io
    import json
    import zipfile

    application_id = ingest(client, tmp_path, "acme/evidence-api", VULNERABLE, "evidence-api")
    response = client.get(f"/api/applications/{application_id}/evidence.zip")
    assert response.status_code == 200 and response.mimetype == "application/zip"
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        evidence_bytes = archive.read("evidence.json")
        manifest = json.loads(archive.read("manifest.json"))
    evidence = json.loads(evidence_bytes)
    assert evidence["system"]["id"] == application_id and evidence["scan_provenance"]
    from backend.storage import audit
    assert any(event["action"] == "report.evidence.export" for event in audit.recent(10))
    assert manifest["files"]["evidence.json"]["sha256"] == hashlib.sha256(evidence_bytes).hexdigest()
    _assert_evidence_http_errors(client, application_id)


def _portfolio_evidence_export(client, tmp_path):
    first_id = ingest(client, tmp_path, "acme/portfolio-one", VULNERABLE, "portfolio-evidence-one")
    second_id = ingest(client, tmp_path, "acme/portfolio-two", VULNERABLE, "portfolio-evidence-two")
    time_window = {"from": "2026-12-01T00:00:00Z", "to": "2026-12-31T23:59:59Z"}
    query = "?from=2026-12-01T00:00:00Z&to=2026-12-31T23:59:59Z"
    response = client.get("/api/reports/portfolio-evidence.zip" + query)
    return response, {first_id, second_id}, time_window


def _assert_portfolio_system_entries(archive, index, expected_ids, time_window):
    import json

    assert index["system_count"] == 2
    assert {item["id"] for item in index["systems"]} == expected_ids
    assert index["time_window"] == time_window
    for item in index["systems"]:
        evidence = json.loads(archive.read(item["file"]))
        assert evidence["system"]["id"] == item["id"]
        assert evidence["time_window"] == time_window


def test_portfolio_evidence_export_contains_visible_systems_and_time_window(client, tmp_path):
    import io
    import json
    import zipfile

    response, expected_ids, time_window = _portfolio_evidence_export(client, tmp_path)
    assert response.status_code == 200 and response.mimetype == "application/zip"
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        index = json.loads(archive.read("index.json"))
        _assert_portfolio_system_entries(archive, index, expected_ids, time_window)


def test_portfolio_evidence_export_manifest_hashes_and_audit_event(client, tmp_path):
    import hashlib
    import io
    import json
    import zipfile

    response, _, _ = _portfolio_evidence_export(client, tmp_path)
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        for filename, metadata in manifest["files"].items():
            assert metadata["sha256"] == hashlib.sha256(archive.read(filename)).hexdigest()
        audit = json.loads(archive.read("portfolio-audit.json"))
        assert any(item["action"] == "report.portfolio_evidence.export" for item in audit["events"])


def test_portfolio_evidence_export_rejects_invalid_window_and_unknown_system(client, tmp_path):
    application_id = ingest(client, tmp_path, "acme/portfolio-scope", VULNERABLE, "portfolio-evidence-scope")
    assert client.get("/api/reports/portfolio-evidence.zip?from=bad-date").status_code == 400
    assert client.get("/api/reports/portfolio-evidence.zip?from=2026-12-31T00:00:00Z&to=2026-12-01T00:00:00Z").status_code == 400
    assert client.get("/api/reports/portfolio-evidence.zip?application_id=not-visible").status_code == 404
    assert client.get(f"/api/reports/portfolio-evidence.zip?application_id={application_id}").status_code == 200


def test_portfolio_evidence_export_bounds_large_portfolios(client, monkeypatch):
    monkeypatch.setattr(
        "backend.route_reports.github_auth.visible",
        lambda _items: [{"id": f"system-{index}"} for index in range(251)],
    )
    response = client.get("/api/reports/portfolio-evidence.zip")
    assert response.status_code == 413
    assert "limited to 250 systems" in response.get_json()["error"]
