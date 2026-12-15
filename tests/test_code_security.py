import hashlib
import json
import subprocess
import time
from pathlib import Path

import pytest

from backend.recommendations.verification import verification_guidance
from backend.repository.findings import (
    CODE_SECURITY_RECOMMENDATIONS,
    CODE_SECURITY_SEVERITY,
    RULE_CATALOGUE,
    code_security_finding,
)
from backend.repository.code_patterns import pattern_issues
from backend.repository.code_python import python_issues
from backend.repository.code_security import analyse_code_security
from backend.repository.code_secrets import secret_suppressed
from backend.repository.ingest import application_from_report
from backend.repository.sarif import to_sarif
from backend.repository.scanner import scan_repository

AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"


def rules(issues):
    return sorted((issue.rule_id, issue.line) for issue in issues)


def test_python_injection_deserialization_and_transport():
    source = '''import os, pickle, subprocess, yaml, requests
from subprocess import run as sh

def handler(user, cursor, app):
    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
    cursor.execute("SELECT * FROM users WHERE name = %s", (user,))
    os.system("ls " + user)
    sh(user, shell=True)
    subprocess.run(["ls", user])
    eval(user)
    pickle.loads(user)
    yaml.load(user)
    yaml.load(user, Loader=yaml.SafeLoader)
    requests.get(user, verify=False)
    app.run(debug=True)
    eval(user)  # nosec - reviewed
'''
    assert rules(python_issues("app.py", source)) == [
        ("REPO-SEC-001", 5), ("REPO-SEC-002", 7), ("REPO-SEC-002", 8), ("REPO-SEC-003", 10),
        ("REPO-SEC-004", 11), ("REPO-SEC-004", 12), ("REPO-SEC-007", 14), ("REPO-SEC-008", 15),
    ]


@pytest.mark.parametrize(
    ("suffix", "language"),
    [
        (".js", "JavaScript"),
        (".go", "Go"),
        (".java", "Java"),
        (".cs", "C#"),
        (".php", "PHP"),
        (".rb", "Ruby"),
    ],
)
def test_request_sink_rules_have_language_specific_source_sink_fixtures(suffix, language):
    fixture = Path(__file__).parent / "fixtures" / "code_security" / f"request_sinks{suffix}"
    issues = pattern_issues(fixture.name, fixture.read_text(encoding="utf-8"), language)

    assert rules(issues) == [("REPO-SEC-009", 1), ("REPO-SEC-010", 2)]
    assert issues[0].details["analysis"] == "same-line source-to-sink heuristic"
    assert issues[0].details["source_line"] == issues[0].details["sink_line"] == 1
    assert issues[0].details["sink"] == "outbound HTTP destination"
    assert issues[1].details["source_line"] == issues[1].details["sink_line"] == 2
    assert issues[1].details["sink"] == "server-side template compiler"


def test_ssrf_patterns_cover_additional_http_client_url_arguments():
    samples = [
        ("Java", "client.uri(request.getParameter(\"url\"));"),
        ("Go", 'http.NewRequest("GET", r.URL.Query().Get("url"), nil)'),
        ("Ruby", "Net::HTTP.get(URI(params[:url]))"),
    ]
    for language, source in samples:
        issues = pattern_issues("sample", source, language)
        assert rules(issues) == [("REPO-SEC-009", 1)]


def _python_source_sink_fixture_issues():
    fixture = Path(__file__).parent / "fixtures" / "code_security" / "request_sinks.py.txt"
    return python_issues(fixture.name, fixture.read_text(encoding="utf-8"))


def _ssrf_fixture_finding(issues):
    return next(item for item in issues if item.rule_id == "REPO-SEC-009")


def _assert_ssrf_source_location(finding):
    assert finding.confidence == "tentative"
    assert finding.details["source_line"] == 5
    assert finding.details["source_api"].endswith("request.args.get")
    assert finding.details["sink_line"] == 6
    assert finding.details["sink"] == "requests.get"


def _assert_normalized_ssrf_evidence(finding):
    normalized = code_security_finding(finding)
    assert normalized["confidence"] == "tentative"
    assert normalized["evidence"]["source_line"] == 5
    assert normalized["evidence"]["sink"] == "requests.get"


def _assert_ssrf_fixture_evidence(issues):
    finding = _ssrf_fixture_finding(issues)
    _assert_ssrf_source_location(finding)
    _assert_normalized_ssrf_evidence(finding)


def _assert_template_fixture_evidence(issues):
    template = next(item for item in issues if item.rule_id == "REPO-SEC-010")
    assert template.confidence == "firm"
    assert template.details["source_line"] == 9
    assert template.details["sink"] == "flask.render_template_string"


def test_unregistered_languages_are_not_claimed_as_source_security_coverage():
    source = "fetch(req.query.url); nunjucks.renderString(req.body.template);"
    assert not pattern_issues("sample.rs", source, "Rust")
    assert not pattern_issues("sample.swift", source, "Swift")


def test_python_ssrf_and_template_injection_include_source_sink_evidence():
    issues = _python_source_sink_fixture_issues()
    assert rules(issues) == [("REPO-SEC-009", 6), ("REPO-SEC-010", 10)]
    _assert_ssrf_fixture_evidence(issues)
    _assert_template_fixture_evidence(issues)


def test_python_ssrf_uses_the_url_argument_for_request_style_clients():
    source = '''from flask import request
import requests
import httpx

def first():
    requests.request("GET", request.args.get("url"))

def second():
    httpx.request("GET", request.args.get("url"))
'''
    issues = [item for item in python_issues("multiarg.py", source) if item.rule_id == "REPO-SEC-009"]

    assert [item.line for item in issues] == [6, 9]
    assert all(item.details["source_api"].endswith("request.args.get") for item in issues)


def test_python_ssrf_detects_keyword_url_arguments():
    source = '''from flask import request
import requests

def first():
    requests.get(url=request.args.get("url"))

def second():
    requests.request(method="GET", url=request.args.get("url"))
'''
    issues = [item for item in python_issues("keyword.py", source) if item.rule_id == "REPO-SEC-009"]

    assert [item.line for item in issues] == [5, 8]


def test_python_ssrf_static_allowlisted_destinations_are_not_flagged():
    source = '''from flask import request
import requests

def safe():
    allowed_endpoint = "https://api.example.com"
    requests.get(allowed_endpoint)
    requests.get("https://api.example.com", params=request.args)
'''
    assert not [item for item in python_issues("safe.py", source) if item.rule_id == "REPO-SEC-009"]


def test_python_ssrf_does_not_trust_unverified_validator_names():
    source = '''from flask import request
import requests

def validate_url(value):
    return value.startswith("https://")

def handler():
    target = request.args.get("url")
    if validate_url(target):
        requests.get(target)
'''
    findings = [
        item for item in python_issues("validator.py", source)
        if item.rule_id == "REPO-SEC-009"
    ]

    assert len(findings) == 1
    assert findings[0].confidence == "tentative"
    assert findings[0].details["source_line"] == 8
    assert findings[0].details["sink_line"] == 10


def test_python_ssrf_recognizes_django_get_and_post_sources():
    source = '''import requests

def first(request):
    target = request.GET.get("url")
    requests.get(target)

def second(request):
    target = request.POST.get("url")
    requests.get(target)
'''
    findings = [
        item for item in python_issues("django_views.py", source)
        if item.rule_id == "REPO-SEC-009"
    ]

    assert [item.line for item in findings] == [5, 9]
    assert [item.details["source_line"] for item in findings] == [4, 8]
    assert all(item.confidence == "tentative" for item in findings)


def test_source_sink_rules_honor_reviewed_line_suppressions():
    python = "requests.get(request.args.get('url'))  # secguard-ignore: reviewed destination allow-list\n"
    javascript = "fetch(req.query.url); // secguard-ignore: reviewed destination allow-list\n"

    assert not [item for item in python_issues("safe.py", python) if item.rule_id == "REPO-SEC-009"]
    assert not pattern_issues("safe.js", javascript, "JavaScript")


def test_static_template_files_and_context_values_are_not_template_injection():
    source = '''from flask import request, render_template, render_template_string

def safe():
    render_template("page.html", value=request.args.get("value"))
    render_template_string("Hello {{ name }}")
    constant_template = "Hello {{ name }}"
    render_template_string(constant_template)
'''
    assert not [item for item in python_issues("safe.py", source) if item.rule_id == "REPO-SEC-010"]


def _assert_security_rule_guidance(rule_id: str, expected_severity: str) -> None:
    assert rule_id in RULE_CATALOGUE
    assert RULE_CATALOGUE[rule_id]["cwe"].startswith("CWE-")
    assert RULE_CATALOGUE[rule_id]["owasp"]
    assert CODE_SECURITY_SEVERITY[rule_id] == expected_severity
    assert CODE_SECURITY_RECOMMENDATIONS[rule_id]
    guidance = verification_guidance({"rule_id": rule_id})
    assert guidance["source"] == "repository-rule-family"
    assert guidance["step"]
    assert guidance["expected_result"]


def test_ssrf_template_and_xpath_rules_have_catalogue_recommendations_and_verification():
    for rule_id in ("REPO-SEC-009", "REPO-SEC-010"):
        _assert_security_rule_guidance(rule_id, "high")
    _assert_security_rule_guidance("REPO-SEC-011", "medium")


def test_django_debug_setting_and_unparsable_files():
    assert rules(python_issues("site/settings.py", "DEBUG = True\n")) == [("REPO-SEC-008", 1)]
    assert python_issues("broken.py", "def (:\n") == []


def test_line_patterns_per_language():
    javascript = (
        "db.query(`SELECT * FROM t WHERE id = ${id}`);\n"
        "db.query('SELECT * FROM t WHERE id = ?', [id]);\n"
        "exec(`git log ${branch}`);\n"
        "/x/.exec(text);\n"
        "eval(payload);\n"
        "// eval(payload);\n"
        "const agent = new https.Agent({ rejectUnauthorized: false });\n"
    )
    assert rules(pattern_issues("a.js", javascript, "JavaScript")) == [
        ("REPO-SEC-001", 1), ("REPO-SEC-002", 3), ("REPO-SEC-003", 5), ("REPO-SEC-007", 7),
    ]
    java = 'stmt.executeQuery("SELECT * FROM t WHERE id = " + id);\nin = new ObjectInputStream(s);\n'
    assert rules(pattern_issues("A.java", java, "Java")) == [("REPO-SEC-001", 1), ("REPO-SEC-004", 2)]
    go = 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %s", id))\ncfg := &tls.Config{InsecureSkipVerify: true}\n'
    assert rules(pattern_issues("a.go", go, "Go")) == [("REPO-SEC-001", 1), ("REPO-SEC-007", 2)]
    php = '$r = mysqli_query($c, "SELECT * FROM t WHERE id = $id");\n$o = unserialize($_COOKIE["x"]);\n'
    assert rules(pattern_issues("a.php", php, "PHP")) == [("REPO-SEC-001", 1), ("REPO-SEC-004", 2)]
    csharp = "var f = new BinaryFormatter();\n"
    assert rules(pattern_issues("A.cs", csharp, "C#")) == [("REPO-SEC-004", 1)]


def test_secrets_in_tree_skip_placeholders_and_tests(tmp_path):
    (tmp_path / "config.yml").write_text(f"aws_key: {AWS_KEY}\napi_key: 'your_api_key_here_123'\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "conftest.py").write_text(f'KEY = "{AWS_KEY}"\neval(x)\n')

    issues = analyse_code_security(tmp_path, history=False)

    assert rules(issues) == [("REPO-SEC-005", 1)]
    assert AWS_KEY not in str(issues[0].to_dict())
    assert AWS_KEY[:4] not in str(issues[0].to_dict())
    assert "secret" not in issues[0].details



def test_builtin_provider_credential_families_are_detected(tmp_path):
    lines = [
        f"aws_access_key={AWS_KEY}",
        f"google_api_key=AIza{'A' * 35}",
        f"slack_token=xoxb-{'A' * 20}",
        f"github_token=ghp_{'A' * 36}",
        f"stripe_secret=sk_live_{'A' * 20}",
        f"sendgrid_token=SG.{'A' * 20}.{'B' * 20}",
        f"npm_token=npm_{'A' * 30}",
        f"pypi_token=pypi-{'A' * 50}",
        f"twilio_key=SK{'a' * 32}",
        f"openai_key=sk-{'A' * 24}",
        f"azure_key=AccountKey={'A' * 40}",
        "-----BEGIN PRIVATE KEY-----",
    ]
    (tmp_path / "settings.env").write_text("\n".join(lines))

    findings = analyse_code_security(tmp_path, history=False)
    kinds = {item.details["kind"] for item in findings}

    assert {
        "AWS access key id",
        "Google API key",
        "Slack token",
        "GitHub token",
        "Stripe secret key",
        "SendGrid API key",
        "npm access token",
        "PyPI upload token",
        "Twilio API key",
        "OpenAI API key",
        "Azure storage account key assignment",
        "Private key block",
    } <= kinds


def test_entropy_detection_finds_high_entropy_credentials_without_exposing_values(tmp_path):
    candidate = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"
    (tmp_path / "settings.env").write_text(f"service_token={candidate}\n")

    (issue,) = analyse_code_security(tmp_path, history=False)

    assert issue.rule_id == "REPO-SEC-005"
    assert issue.details["kind"] == "High-entropy credential candidate"
    assert candidate not in json.dumps(issue.to_dict())


def test_repository_custom_secret_patterns_are_loaded_and_redacted(tmp_path):
    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "secrets.json").write_text(json.dumps({
        "patterns": [
            {"name": "Acme deployment token", "regex": r"ACME-[A-Z0-9]{20}"},
            {"name": "Unsafe nested expression", "regex": r"(.+)+"},
        ]
    }))
    token = "ACME-ABCDEFGHIJKLMNOPQRST"
    (tmp_path / "settings.env").write_text(f"DEPLOYMENT_TOKEN={token}\n")

    issues = analyse_code_security(tmp_path, history=False)

    assert any(issue.details.get("kind") == "Acme deployment token" for issue in issues)
    assert all(token not in json.dumps(issue.to_dict()) for issue in issues)


def test_secret_scanning_performance_and_false_positive_fixture(tmp_path):
    benign = [f"setting_{index}=ordinary-configuration-value-{index}" for index in range(2000)]
    candidates = [
        "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY",
        "Q8mP2vR6xT0bN4kL9sD3fH7jW1cA5eG",
        "Z5rT8mQ2pL7vC1xN9dF4hJ6kS3bW0eA",
    ]
    content = "\n".join(benign + [f"service_token={value}" for value in candidates])
    content += "\napi_token=your_placeholder_token_value_123456\n"
    (tmp_path / "settings.env").write_text(content)

    started = time.perf_counter()
    findings = analyse_code_security(tmp_path, history=False)
    elapsed = time.perf_counter() - started

    assert len(findings) == len(candidates)
    assert {item.details["kind"] for item in findings} == {"High-entropy credential candidate"}
    assert elapsed < 5.0


def test_entropy_detection_ignores_low_entropy_and_placeholders(tmp_path):
    (tmp_path / "settings.env").write_text(
        "service_token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "api_token=your_placeholder_token_value_123456\n"
    )

    assert analyse_code_security(tmp_path, history=False) == []



def test_secret_suppressions_require_rationale_and_unexpired_date():
    assert secret_suppressed(
        "TOKEN=value # secguard-secret-ignore expires=2099-12-31 reason=approved test credential"
    )
    assert not secret_suppressed(
        "TOKEN=value # secguard-secret-ignore expires=2000-01-01 reason=approved test credential"
    )
    assert not secret_suppressed(
        "TOKEN=value # secguard-secret-ignore expires=2099-12-31"
    )
    assert not secret_suppressed("TOKEN=value # nosec - reviewed")


def test_configured_secret_suppressions_require_rationale_and_expiry(tmp_path):
    secret = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"
    fingerprint = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:24]
    config_dir = tmp_path / ".secguard"
    config_dir.mkdir()
    (tmp_path / "settings.env").write_text(f"service_token={secret}\n")
    config_path = config_dir / "secrets.json"

    config_path.write_text(json.dumps({
        "schema_version": 1,
        "suppressions": [{
            "id": "missing-rationale",
            "rule_id": "REPO-SEC-005",
            "path_glob": "settings.env",
            "fingerprint": fingerprint,
            "expires_at": "2099-12-31",
        }],
    }))
    assert any(issue.rule_id == "REPO-SEC-005" for issue in analyse_code_security(tmp_path, history=False))

    config_path.write_text(json.dumps({
        "schema_version": 1,
        "suppressions": [{
            "id": "approved-token",
            "rule_id": "REPO-SEC-005",
            "path_glob": "settings.env",
            "fingerprint": fingerprint,
            "rationale": "Approved fixture credential",
            "expires_at": "2099-12-31",
        }],
    }))
    assert analyse_code_security(tmp_path, history=False) == []

    config_path.write_text(json.dumps({
        "schema_version": 1,
        "suppressions": [{
            "id": "expired-token",
            "rule_id": "REPO-SEC-005",
            "path_glob": "settings.env",
            "fingerprint": fingerprint,
            "rationale": "Approved fixture credential",
            "expires_at": "2000-01-01",
        }],
    }))
    assert any(issue.rule_id == "REPO-SEC-005" for issue in analyse_code_security(tmp_path, history=False))


def _git(root, *arguments):
    subprocess.run(["git", "-C", str(root), *arguments], check=True, capture_output=True)


def test_git_history_scanning_is_opt_in_and_configurable(tmp_path):
    target = _repository_with_removed_secret(tmp_path, "settings.env")
    target.write_text("AWS=${AWS_ACCESS_KEY_ID}\n")
    _git(tmp_path, "commit", "-qam", "replace secret with environment variable")

    assert analyse_code_security(tmp_path) == []

    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "secrets.json").write_text(json.dumps({
        "schema_version": 1,
        "history": {"enabled": True},
    }))
    assert any(
        issue.rule_id == "REPO-SEC-006"
        for issue in analyse_code_security(tmp_path)
    )


def test_removed_secret_is_found_in_history(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "dev@example.invalid")
    _git(tmp_path, "config", "user.name", "Dev")
    settings = tmp_path / "settings.env"
    settings.write_text(f"AWS={AWS_KEY}\n")
    _git(tmp_path, "add", "settings.env")
    _git(tmp_path, "commit", "-qm", "add config")
    settings.write_text("AWS=${AWS_ACCESS_KEY_ID}\n")
    _git(tmp_path, "commit", "-qam", "use env")

    (issue,) = analyse_code_security(tmp_path, history=True)

    assert (issue.rule_id, issue.path, issue.line) == ("REPO-SEC-006", "settings.env", 0)
    assert len(issue.details["commit"]) == 40
    assert len(issue.details["fingerprint"]) == 24
    assert issue.details["evidence_redacted"] is True
    assert "secret" not in issue.details
    assert analyse_code_security(tmp_path, history=False) == []


def test_scan_reports_code_security_findings_end_to_end(tmp_path):
    (tmp_path / "app.py").write_text("import os\n\ndef run(cmd):\n    os.system(cmd)\n")

    report = scan_repository(tmp_path, {"name": "acme/portal"})

    (finding,) = [item for item in report["findings"] if item["rule_id"].startswith("REPO-SEC-")]
    assert (finding["rule_id"], finding["severity"], finding["location"]) == ("REPO-SEC-002", "high", "app.py:4")
    assert finding["cwe"] == "CWE-78"
    assert report["health"]["security"]["score"] < 100


def test_code_security_findings_reach_sarif_and_storage(tmp_path):
    (tmp_path / "app.py").write_text("import os\n\ndef run(cmd):\n    os.system(cmd)\n")
    report = scan_repository(tmp_path, {"name": "acme/portal"})

    sarif = to_sarif(report)
    rule = next(rule for rule in sarif["runs"][0]["tool"]["driver"]["rules"] if rule["id"] == "REPO-SEC-002")
    assert "argument list" in rule["help"]["text"]
    _, findings = application_from_report(report)
    assert any(item["rule_id"] == "REPO-SEC-002" for item in findings)


def test_constant_only_strings_and_suppressed_debug_are_not_reported():
    source = '''import os

def handler(cursor):
    cursor.execute("SELECT " + "* FROM users")
    os.system("echo " + "hello")
    cursor.execute("SELECT * FROM {}".format("users"))
'''
    assert python_issues("app.py", source) == []
    assert python_issues("site/settings.py", "DEBUG = True  # nosec - local only\n") == []


def test_snippets_never_contain_the_secret():
    (issue,) = python_issues("app.py", f'import os\nos.system("deploy --key {AWS_KEY} " + target)\n')

    assert AWS_KEY not in issue.snippet
    assert "[REDACTED]" in issue.snippet


def _repository_with_removed_secret(root, path):
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"AWS={AWS_KEY}\n")
    _git(root, "add", path)
    _git(root, "commit", "-qm", "add config")
    return target


def test_history_is_read_when_scanning_a_subdirectory(tmp_path):
    target = _repository_with_removed_secret(tmp_path, "packages/api/settings.env")
    target.write_text("AWS=${AWS_ACCESS_KEY_ID}\n")
    _git(tmp_path, "commit", "-qam", "use env")

    (issue,) = analyse_code_security(tmp_path / "packages" / "api", history=True)

    assert (issue.rule_id, issue.path) == ("REPO-SEC-006", "settings.env")


def test_secret_in_an_oversized_file_is_not_reported_as_removed(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.repository.code_security.MAX_SOURCE_BYTES", 10)
    _repository_with_removed_secret(tmp_path, "settings.env")

    assert analyse_code_security(tmp_path) == []



def test_oversized_source_skip_is_exposed_in_coverage(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.repository.code_security.MAX_SOURCE_BYTES", 10)
    _repository_with_removed_secret(tmp_path, "settings.env")
    coverage = {}

    assert analyse_code_security(tmp_path, source_coverage=coverage) == []
    assert coverage == {
        "status": "partial",
        "source_files_eligible": 1,
        "source_files_analysed": 0,
        "source_files_skipped": 1,
        "source_files_not_applicable": 0,
        "source_analysis_errors": [],
        "source_analysis_errors_omitted": 0,
        "files_skipped": 1,
        "max_file_bytes": 10,
        "skipped_paths": ["settings.env"],
        "skipped_paths_omitted": 0,
        "archives_scanned": 0,
        "archive_members_scanned": 0,
        "archive_files_skipped": 0,
        "archive_errors": [],
        "repository_traversal": {
            "excluded_directories": [{"path": ".git", "reason": "default_policy_directory"}],
            "excluded_files": [],
            "files_visited": 1,
        },
    }



def test_git_history_secret_values_never_enter_scan_report(tmp_path):
    target = _repository_with_removed_secret(tmp_path, "settings.env")
    target.write_text("AWS=${AWS_ACCESS_KEY_ID}\n")
    _git(tmp_path, "commit", "-qam", "replace secret with environment variable")

    report = scan_repository(tmp_path, {"name": "acme/portal"}, secret_history=True)
    serialized = json.dumps(report)

    assert any(item["rule_id"] == "REPO-SEC-006" for item in report["findings"])
    assert AWS_KEY not in serialized
    assert AWS_KEY[:8] not in serialized



def test_mendix_xpath_concatenation_is_reported_when_passed_to_core_query_api():
    source = '''String xpath = "//" + entityName + "[" + attr + "='" + value + "']";
List<IMendixObject> results = Core.retrieveXPathQueryAsync(context, xpath, 1, 0, Collections.emptyMap(), 0).get();
'''
    (issue,) = pattern_issues("javasource/actions/Import.java", source, "Java")

    assert issue.rule_id == "REPO-SEC-011"
    assert issue.line == 1
    assert issue.confidence == "tentative"
    assert issue.details["source_line"] == 1
    assert issue.details["sink_line"] == 2
    assert issue.details["sink"] == "Mendix Core.retrieveXPathQuery"
    normalized = code_security_finding(issue)
    assert normalized["cwe"] == "CWE-643"
    assert normalized["severity"] == "medium"


def test_static_mendix_xpath_query_is_not_reported():
    source = '''String xpath = "//Sales.Customer[Status='Active']";
List<IMendixObject> results = Core.retrieveXPathQueryAsync(context, xpath, 1, 0, Collections.emptyMap(), 0).get();
'''
    assert not pattern_issues("javasource/actions/Import.java", source, "Java")



def test_mendix_xpath_tainted_spreadsheet_value_is_reported_as_source_to_sink():
    source = '''String customerId = getCellValue(row.getCell(2));
IMendixObject customer = retrieveSingleObject(context, Customer.entityName, "CustomerID", customerId);
private IMendixObject retrieveSingleObject(IContext context, String entityName, String attr, String value) throws Exception {
    String xpath = "//" + entityName + "[" + attr + "='" + value + "']";
    List<IMendixObject> results = Core.retrieveXPathQueryAsync(context, xpath, 1, 0, Collections.emptyMap(), 0).get();
    return results.isEmpty() ? null : results.get(0);
}
'''
    (issue,) = pattern_issues("javasource/actions/Import.java", source, "Java")

    assert issue.rule_id == "REPO-SEC-011"
    assert issue.confidence == "firm"
    assert issue.details["source_api"] == "spreadsheet/request value passed into XPath query parameter"
    assert issue.details["analysis"] == "same-file source-to-method-parameter-to-XPath-sink"
    assert issue.details["source_line"] == 1
    assert issue.details["sink_line"] == 5



def test_source_coverage_accounts_for_analysed_and_non_applicable_files(tmp_path):
    (tmp_path / "app.py").write_text("print('safe')\n")
    (tmp_path / "README.md").write_text("# Documentation\n")
    coverage = {}

    analyse_code_security(tmp_path, history=False, source_coverage=coverage)

    assert coverage["status"] == "completed"
    assert coverage["source_files_eligible"] == 1
    assert coverage["source_files_analysed"] == 1
    assert coverage["source_files_not_applicable"] == 1
    assert coverage["files_skipped"] == 0
    assert coverage["source_analysis_errors"] == []


def test_unreadable_eligible_source_file_is_reported_as_partial(tmp_path, monkeypatch):
    (tmp_path / "broken.py").write_text("print('not readable')\n")
    (tmp_path / "README.md").write_text("# Documentation\n")
    original = Path.read_text

    def read_text(path, *args, **kwargs):
        if path.name == "broken.py":
            raise OSError("permission denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    coverage = {}

    analyse_code_security(tmp_path, history=False, source_coverage=coverage)

    assert coverage["status"] == "partial"
    assert coverage["source_files_eligible"] == 1
    assert coverage["source_files_analysed"] == 0
    assert coverage["source_files_not_applicable"] == 1
    assert coverage["files_skipped"] == 1
    assert coverage["source_analysis_errors"] == [{"path": "broken.py", "error": "OSError"}]
    assert coverage["skipped_paths"] == ["broken.py"]
