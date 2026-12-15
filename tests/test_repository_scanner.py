import ast
import json
import subprocess
import time
from datetime import datetime, timezone

import pytest

from backend import app as app_module
from backend.repository import code_secrets, licenses, manifests
from backend.repository.__main__ import main
from backend.repository.health import benchmark, grade, health_summary
from backend.repository.manifests import Dependency, discover_dependencies, iter_files
from backend.repository.quality import (
    analyse_quality,
    cognitive_complexity,
    cyclomatic_complexity,
)
from backend.repository.reachability import (
    IMPORTED,
    NOT_IMPORTED,
    UNKNOWN,
    ReachabilityIndex,
)
from backend.repository.sarif import to_sarif
from backend.repository.sbom import cyclonedx, purl, spdx
from backend.repository.scanner import scan_repository
from backend.repository.suggestions import (
    build_review,
    commentable_lines,
    suggested_line,
)
from backend.repository.typosquat import damerau_levenshtein, typosquat_target
from backend.repository.versions import (
    CARGO,
    MAVEN,
    NPM,
    NUGET,
    PUB,
    PYPI,
    RUBYGEMS,
    is_breaking_upgrade,
    newest_satisfying,
    satisfies,
)
from backend.storage import scans

TODAY = datetime(2026, 10, 1, tzinfo=timezone.utc)


def _release(when):
    return [{"upload_time_iso_8601": when}]


REGISTRY = {
    "https://pypi.org/pypi/jinja2/json": {
        "info": {"license_expression": "BSD-3-Clause", "version": "3.1.6"},
        "releases": {
            "2.10": _release("2017-11-08T00:00:00Z"),
            "2.10.1": _release("2019-04-06T00:00:00Z"),
            "2.11.3": _release("2021-01-31T00:00:00Z"),
            "3.1.6": _release("2025-03-05T00:00:00Z"),
        },
    },
    "https://pypi.org/pypi/flask/json": {
        "info": {"license_expression": "BSD-3-Clause", "version": "3.1.0"},
        "releases": {"3.0.0": _release("2023-09-30T00:00:00Z"), "3.1.0": _release("2024-11-13T00:00:00Z")},
    },
    "https://pypi.org/pypi/oldlib/json": {
        "info": {"license": "GPL-3.0-only", "version": "1.0"},
        "releases": {"1.0": _release("2019-01-01T00:00:00Z")},
    },
    "https://registry.npmjs.org/lodash": {
        "dist-tags": {"latest": "4.17.21"},
        "versions": {"4.17.21": {"license": "MIT"}},
        "time": {"created": "2012-04-23T00:00:00Z", "4.17.15": "2019-07-19T00:00:00Z", "4.17.21": "2021-02-20T00:00:00Z"},
        "maintainers": [{"name": "a"}, {"name": "b"}],
    },
    "https://registry.npmjs.org/left-pad": {
        "dist-tags": {"latest": "1.3.0"},
        "versions": {"1.3.0": {"license": "WTFPL", "deprecated": "use String.prototype.padStart()"}},
        "time": {"created": "2014-03-14T00:00:00Z", "1.3.0": "2018-04-09T00:00:00Z"},
        "maintainers": [{"name": "a"}],
    },
    "https://registry.npmjs.org/expresss": {
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"license": "MIT"}},
        "time": {"created": "2026-09-20T00:00:00Z", "1.0.0": "2026-09-20T00:00:00Z"},
        "maintainers": [{"name": "x"}],
    },
    "https://api.npmjs.org/downloads/point/last-week/expresss": {"downloads": 12},
}

OSV = {
    "GHSA-jinja": {
        "id": "GHSA-jinja",
        "summary": "Sandbox escape",
        "aliases": ["CVE-2019-10906", "PYSEC-jinja"],
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "jinja2", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]}],
    },
    "PYSEC-jinja": {
        "id": "PYSEC-jinja",
        "aliases": ["CVE-2019-10906", "GHSA-jinja"],
        "affected": [{"package": {"name": "jinja2", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]}],
    },
    "GHSA-lodash": {
        "id": "GHSA-lodash",
        "summary": "Prototype pollution",
        "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}],
    },
}


def fake_fetch(url):
    if url.startswith("https://api.osv.dev/v1/vulns/"):
        return OSV.get(url.rsplit("/", 1)[-1])
    return REGISTRY.get(url)


def fake_post(_url, payload):
    hits = {("jinja2", "2.10"): ["GHSA-jinja", "PYSEC-jinja"], ("lodash", "4.17.15"): ["GHSA-lodash"]}
    return {
        "results": [
            {"vulns": [{"id": identifier} for identifier in hits.get((query["package"]["name"], query["version"]), [])]}
            for query in payload["queries"]
        ]
    }


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nflask>=3.0,<4.0\noldlib==1.0\nreqeusts==1.0.0\n")
    (tmp_path / "package.json").write_text(json.dumps({
        "name": "demo", "license": "MIT",
        "dependencies": {"lodash": "4.17.15", "left-pad": "1.3.0", "expresss": "1.0.0"},
        "devDependencies": {"jest": "^29.0.0"},
    }))
    (tmp_path / "app.py").write_text(
        '"""Demo."""\nimport flask\nimport oldlib\n\n\ndef run(a, b, c, d, e, f, g):\n'
        '    unused = 1\n    if a:\n        return flask\n    return None\n    print("never")\n'
    )
    (tmp_path / "index.js").write_text("const _ = require('lodash');\n")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package.json").write_text("{}")
    return tmp_path


@pytest.fixture
def report(repo):
    return scan_repository(repo, {"name": "acme/demo", "provider": "github"}, fetch=fake_fetch, post=fake_post, today=TODAY)


def _rules(report):
    return [finding["rule_id"] for finding in report["findings"]]


def test_license_expressions():
    assert licenses.evaluate("(MIT OR Apache-2.0)").category == licenses.PERMISSIVE
    assert licenses.evaluate("MIT/Apache-2.0").category == licenses.PERMISSIVE
    assert licenses.evaluate("Apache-2.0 AND GPL-2.0-only").category == licenses.STRONG_COPYLEFT
    assert licenses.evaluate("GPL-3.0 OR Commercial").dual_license_trap
    assert licenses.evaluate("SEE LICENSE IN LICENSE").category == licenses.UNKNOWN
    assert licenses.evaluate("UNLICENSED").category == licenses.NON_COMMERCIAL
    assert licenses.conflicts_with_project(licenses.STRONG_COPYLEFT, licenses.PERMISSIVE)
    assert not licenses.conflicts_with_project(licenses.STRONG_COPYLEFT, licenses.STRONG_COPYLEFT)


def test_version_ranges_and_breaking_upgrades():
    assert satisfies(NPM, "^1.2.3", "1.9.0") and not satisfies(NPM, "^1.2.3", "2.0.0")
    assert satisfies(NPM, "~0.2.1", "0.2.9") and not satisfies(NPM, "^0.0.3", "0.0.4")
    assert newest_satisfying(PYPI, ">=2.32,<3.0", ["2.31.0", "2.32.3", "2.33.0rc1", "3.0.0"]) == "2.32.3"
    assert is_breaking_upgrade(NPM, "0.21.4", "0.22.0")
    assert not is_breaking_upgrade(PYPI, "2.10", "2.11.3")


def test_manifests_skip_vendored_directories(repo):
    names = {dependency.name for dependency in discover_dependencies(repo)}
    assert {"jinja2", "flask", "lodash", "jest"} <= names
    assert all("node_modules" not in dependency.manifest for dependency in discover_dependencies(repo))



@pytest.mark.parametrize(
    ("ecosystem", "candidate", "expected"),
    [
        (CARGO, "tokioo", "tokio"),
        (MAVEN, "com.fasterxml.jackson.cores:jackson-databind", "com.fasterxml.jackson.core:jackson-databind"),
        (NUGET, "newtonsoft.jso", "newtonsoft.json"),
        (PUB, "httpp", "http"),
        (RUBYGEMS, "nokogirii", "nokogiri"),
    ],
)
def test_typosquat_detection_covers_additional_ecosystems(ecosystem, candidate, expected):
    signal = typosquat_target(ecosystem, candidate)
    assert signal is not None
    assert signal.target == expected

def test_typosquatting():
    assert typosquat_target(PYPI, "reqeusts").target == "requests"
    assert typosquat_target(NPM, "expresss").target == "express"
    assert typosquat_target(PYPI, "requests") is None
    assert typosquat_target(NPM, "@types/react") is None
    assert damerau_levenshtein("reqeusts", "requests") == 1


def test_reachability(repo):
    index = ReachabilityIndex(repo)
    assert index.status(Dependency("flask", PYPI, "3.1.0")) == IMPORTED
    assert index.status(Dependency("jinja2", PYPI, "2.10")) == NOT_IMPORTED
    assert index.status(Dependency("lodash", NPM, "4.17.15")) == IMPORTED
    assert index.status(Dependency("@types/node", NPM, "1.0.0")) == UNKNOWN

    evidence = index.evidence(Dependency("flask", PYPI, "3.1.0"))
    assert evidence["matches"] == [{"path": "app.py", "line": 2, "symbol": "flask"}]
    assert evidence["unknown_reason"] is None
    unknown = index.evidence(Dependency("@types/node", NPM, "1.0.0"))
    assert unknown["unknown_reason"] == "type_declarations_do_not_have_runtime_imports"


def test_vulnerabilities_are_deduplicated_and_get_minimum_fix(report):
    _assert_jinja_vulnerability(report)
    _assert_lodash_vulnerability(report)
    assert report["advisory_sources"]["osv"]["status"] == "available"
    assert report["statistics"]["advisory_coverage_complete"] is True



def test_osv_unavailability_is_explicit_in_repository_report(repo):
    report = scan_repository(
        repo,
        {"name": "acme/demo", "provider": "github"},
        fetch=fake_fetch,
        post=lambda _url, _payload: None,
        today=TODAY,
    )

    assert report["advisory_sources"]["osv"]["status"] == "unavailable"
    assert report["statistics"]["advisory_coverage_complete"] is False
    assert report["statistics"]["advisory_lookup_status"] == "unavailable"
    assert report["scan"]["status"] == "partial"
    assert report["scan"]["coverage"]["advisory_coverage_complete"] is False
    assert any("Vulnerability advisory coverage is incomplete" in item["reason"] for item in report["scan"]["limitations"])

def _assert_jinja_vulnerability(report):
    jinja = [finding for finding in report["findings"] if finding["rule_id"] == "REPO-DEP-001" and finding["evidence"]["package"] == "jinja2"]
    assert len(jinja) == 1
    assert jinja[0]["evidence"]["upgrade_to"] == "2.10.1"
    assert jinja[0]["evidence"]["breaking_upgrade"] is False
    assert jinja[0]["confidence"] == "tentative"
    assert jinja[0]["location"] == "requirements.txt:1"


def _assert_lodash_vulnerability(report):
    lodash = next(finding for finding in report["findings"] if finding["evidence"].get("package") == "lodash" and finding["rule_id"] == "REPO-DEP-001")
    assert lodash["severity"] == "critical" and lodash["confidence"] == "confirmed"
    assert "4.17.19" in lodash["recommendation"]


def test_supply_chain_and_license_findings(report):
    _assert_typosquat_findings(report)
    _assert_license_findings(report)
    _assert_deprecated_package_finding(report)
    _assert_maintainer_concentration_findings(report)
    assert report["licenses"]["project"] == "MIT"


def _assert_maintainer_concentration_findings(report):
    _assert_exactly_one_registry_maintainer(report)
    _assert_no_multi_maintainer_false_positive(report)


def _assert_exactly_one_registry_maintainer(report):
    finding = next(item for item in report["findings"] if item["rule_id"] == "REPO-DEP-007" and item["evidence"]["package"] == "left-pad")
    assert (finding["evidence"]["maintainer_count"], finding["evidence"]["maintainer_count_source"], finding["evidence"]["maintainer_count_threshold"]) == (1, "registry", 1)
    assert (finding["severity"], finding["confidence"]) == ("informational", "tentative")


def _assert_no_multi_maintainer_false_positive(report):
    assert all(item["evidence"]["package"] != "lodash" for item in report["findings"] if item["rule_id"] == "REPO-DEP-007")


def _assert_typosquat_findings(report):
    squats = {finding["evidence"]["package"]: finding for finding in report["findings"] if finding["rule_id"] == "REPO-SUP-001"}
    assert squats["expresss"]["severity"] == "critical"
    assert squats["reqeusts"]["severity"] == "high"


def _assert_license_findings(report):
    rules = _rules(report)
    assert "REPO-DEP-002" in rules
    assert "REPO-LIC-001" in rules


def _assert_deprecated_package_finding(report):
    assert any(f["rule_id"] == "REPO-DEP-003" and f["evidence"]["package"] == "oldlib" for f in report["findings"])
    flask = next(record for record in report["dependencies"] if record["name"] == "flask")
    assert flask["version"] == "3.1.0" and flask["resolved_from_range"]


def test_quality_metrics(repo):
    quality = analyse_quality(repo)
    rules = {issue.rule_id for issue in quality.issues}
    assert {"REPO-MNT-003", "REPO-MNT-006", "REPO-MNT-007", "REPO-MNT-011"} <= rules
    assert quality.metrics()["docstring_coverage"] is not None


def test_hotspots_exclude_tests_before_applying_limit(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "helper.py").write_text("def helper(x):\n    if x:\n        return 1\n    return 0\n")
    (tmp_path / "test_external.py").write_text("def expensive(x):\n    if x:\n        return 1\n    return 0\n")
    (tmp_path / "production.py").write_text(
        "def test_embedded(x):\n    def nested():\n        return x\n    if x:\n        return nested()\n    return 0\n"
        "def testability(x):\n    return x\n"
        "class TestFeature:\n    def test_case(self):\n        return True\n    def helper(self):\n        return True\n"
        "class TestRunner:\n    def execute(self):\n        return True\n"
    )

    quality = analyse_quality(tmp_path)
    hotspots = quality.hotspots()
    assert {(item["path"], item["name"]) for item in hotspots} == {
        ("production.py", "testability"), ("production.py", "execute")
    }
    assert len(quality.hotspots(limit=1)) == 1
    assert quality.metrics()["functions"] == 8


def test_custom_hotspot_patterns_reach_cli_report(tmp_path):
    (tmp_path / "checks").mkdir()
    (tmp_path / "checks" / "verification.py").write_text("def verify(x):\n    return x\n")
    (tmp_path / "application.py").write_text("def production(x):\n    return x\n")
    output = tmp_path / "report.json"

    assert main([
        "scan", str(tmp_path), "--offline", "--no-history", "--output", str(output),
        "--test-path-pattern", "**/checks/*.py",
    ]) == 0
    report = json.loads(output.read_text())
    assert [(item["path"], item["name"]) for item in report["quality"]["hotspots"]] == [
        ("application.py", "production")
    ]
    assert report["quality"]["metrics"]["functions"] == 2


def test_complexity_measures():
    tree = ast.parse(
        "def f(x):\n    if x and x > 1:\n        for i in x:\n            if i:\n                return 1\n"
        "    elif x:\n        return 2\n    return 3\n"
    )
    function = tree.body[0]
    assert cyclomatic_complexity(function) == 6
    assert cognitive_complexity(function) == 8


def test_duplicate_blocks(tmp_path):
    block = "\n".join(f"    total = total + value_{index} * factor_{index}" for index in range(10))
    (tmp_path / "a.py").write_text(f"def a(total):\n{block}\n    return total\n")
    (tmp_path / "b.py").write_text(f"def b(total):\n{block}\n    return total\n")
    quality = analyse_quality(tmp_path)
    assert any(issue.rule_id == "REPO-MNT-008" for issue in quality.issues)
    assert quality.duplicated_lines > 0


def test_health_and_benchmark(report):
    assert grade(95) == "A" and grade(59) == "F"
    assert report["health"]["overall"]["grade"] in "ABCDF"
    assert report["health"]["security"]["score"] < 100
    clean = health_summary([], {"freshness_index": 100}, {"has_readme": True})
    assert clean["overall"]["grade"] == "A" and clean["overall"]["stars"] == 5.0
    ranks = benchmark({"a": 90, "b": 60, "c": 75})
    assert ranks["a"]["percentile"] == 100 and ranks["c"]["delta_from_median"] == 0


def _assert_health_dimension_explanation(aspect):
    assert aspect["grade"] in "ABCDF"
    assert aspect["explanation"]["formula"]
    assert isinstance(aspect["explanation"]["strengths"], list)
    assert isinstance(aspect["explanation"]["limitations"], list)


def test_representative_offline_repository_report_has_calibrated_explanations(report):
    health = report["health"]
    assert health["scoring_version"] == "repository-health/2"
    assert 0 <= health["overall"]["score"] <= 100
    assert health["security"]["score"] < 100
    assert health["security"]["explanation"]["drivers"]
    assert health["open_source"]["explanation"]["drivers"]
    for name in ("overall", "security", "open_source", "maintainability"):
        _assert_health_dimension_explanation(health[name])


def test_sbom_and_sarif(report):
    _assert_cyclonedx(report)
    _assert_spdx(report)
    _assert_sarif(report)


def _assert_cyclonedx(report):
    assert purl(NPM, "@scope/pkg", "1.0.0") == "pkg:npm/%40scope/pkg@1.0.0"
    bom = cyclonedx(report)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    assert any(component["name"] == "lodash" for component in bom["components"])
    assert bom["vulnerabilities"]


def _assert_spdx(report):
    document = spdx(report)
    assert document["spdxVersion"] == "SPDX-2.3"
    assert len({package["SPDXID"] for package in document["packages"]}) == len(document["packages"])


def _assert_sarif(report):
    sarif = to_sarif(report)
    run = sarif["runs"][0]
    assert run["results"] and all(result["ruleIndex"] < len(run["tool"]["driver"]["rules"]) for result in run["results"])
    assert all(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for result in run["results"])
    assert all(result["level"] != "error" for result in run["results"] if result["ruleId"].startswith("REPO-MNT-"))


def test_pull_request_suggestions(report, repo):
    assert commentable_lines("@@ -1,2 +1,3 @@\n a\n-b\n+c\n+d\n") == {1, 2, 3}
    assert suggested_line("jinja2==2.10", "2.10", "2.10.1") == "jinja2==2.10.1"
    assert suggested_line("jinja2==2.10.5", "2.10", "2.10.1") is None
    comments, body = build_review(report, {"requirements.txt": {1}, "app.py": {6}}, repo)
    suggestion = next(comment for comment in comments if comment.path == "requirements.txt")
    assert "```suggestion\njinja2==2.10.1\n```" in suggestion.body
    assert any(comment.path == "app.py" for comment in comments)
    assert "SecGuard health" in body


def test_cli_writes_outputs(repo, tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    output = tmp_path / "out"
    output.mkdir()
    code = main(["scan", str(repo), "--offline", "--output", str(output / "r.json"),
                 "--sarif", str(output / "s.sarif"), "--cyclonedx", str(output / "c.json"), "--spdx", str(output / "p.json"),
                 "--fail-on", "high"])
    assert code == 1
    for name in ("r.json", "s.sarif", "c.json", "p.json"):
        assert json.loads((output / name).read_text())


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def test_ingest_and_serve_repository_scan(client, report):
    application_id = _ingest_repository_scan(client, report)
    _assert_repository_listing(client)
    _assert_repository_findings(client, application_id)
    _assert_repository_sbom(client, application_id)
    _assert_repository_quality(client, application_id)
    details = client.get(f"/api/applications/{application_id}").get_json()["application"]
    scan = details["repository"]["scan"]
    assert scan["status"] == "partial"
    assert any("no resolved version" in item["reason"] for item in scan["limitations"])
    assert scan["coverage"]["ecosystem_coverage"]
    assert scan["provenance"]["provider"] == "github"


def _ingest_repository_scan(client, report):
    response = client.post("/api/repository/scans", json=report)
    assert response.status_code == 201
    return response.get_json()["application_id"]


def _assert_repository_listing(client):
    listed = client.get("/api/applications").get_json()["applications"]
    assert listed[0]["repository"] == "acme/demo" and listed[0]["platform"] == "Repository"
    assert listed[0]["health"]["overall"]["grade"]


def _assert_repository_findings(client, application_id):
    findings = client.get(f"/api/applications/{application_id}/findings").get_json()["findings"]
    assert {finding["platform"] for finding in findings} == {"Repository"}


def _assert_repository_sbom(client, application_id):
    bom = client.get(f"/api/applications/{application_id}/sbom?format=spdx")
    assert bom.status_code == 200 and "attachment" in bom.headers["Content-Disposition"]
    assert client.get(f"/api/applications/{application_id}/sbom?format=xml").status_code == 400


def _assert_repository_quality(client, application_id):
    quality = client.get(f"/api/applications/{application_id}/quality").get_json()
    assert quality["quality"]["findings"]
    assert client.get("/api/portfolio/summary").status_code == 200


def test_ingest_rejects_tampered_reports(client, report):
    assert client.post("/api/repository/scans", json={"schema": "other"}).status_code == 400
    forged = {**report, "findings": [{"rule_id": "REPO-DEP-001", "severity": "critical", "risk": {"score": 0}, "category": "x"}]}
    response = client.post("/api/repository/scans", json=forged)
    assert response.status_code == 201
    stored = client.get(f"/api/applications/{response.get_json()['application_id']}/findings").get_json()["findings"][0]
    assert stored["category"] == "supply-chain" and stored["risk"]["score"] > 0
    assert client.post("/api/repository/scans", json={**report, "repository": {"name": "../../etc"}}).status_code == 400


def test_cli_returns_failed_status_when_repository_exceeds_resource_limit(repo, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(manifests, "MAX_REPOSITORY_FILES", 0)
    output = tmp_path / "limited.json"
    status = main(["scan", str(repo), "--offline", "--output", str(output)])
    assert status == 2
    assert not output.exists()
    assert "maximum of 0 files" in capsys.readouterr().err


def test_cli_records_application_name(repo, tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("SECGUARD_APPLICATION_NAME", "Customer Portal")
    output = tmp_path / "named.json"
    main(["scan", str(repo), "--offline", "--output", str(output)])
    assert json.loads(output.read_text())["repository"]["application_name"] == "Customer Portal"
    main(["scan", str(repo), "--offline", "--output", str(output), "--application-name", "Billing"])
    assert json.loads(output.read_text())["repository"]["application_name"] == "Billing"
    with pytest.raises(SystemExit):
        main(["scan", str(repo), "--offline", "--output", str(output), "--application-name", "x" * 81])


def test_manual_scheduled_and_ci_scans_share_stable_finding_identity(repo):
    fingerprints = []
    for trigger in ("workflow_dispatch", "schedule", "push"):
        report = scan_repository(
            repo,
            {
                "name": "acme/demo",
                "provider": "github",
                "commit": "same-commit",
                "ref": "refs/heads/main",
                "trigger": trigger,
            },
            fetch=fake_fetch,
            post=fake_post,
            today=TODAY,
        )
        sarif = to_sarif(report)
        fingerprints.append([
            item["partialFingerprints"]["secguardFinding/v1"]
            for run in sarif["runs"]
            for item in run["results"]
        ])
    assert fingerprints[0]
    assert fingerprints[0] == fingerprints[1] == fingerprints[2]


def test_disabling_git_history_secret_scan_marks_coverage_partial(repo):
    report = scan_repository(
        repo,
        {"name": "acme/demo", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
        secret_history=False,
    )
    assert report["scan"]["coverage"]["git_history"]["status"] == "disabled"
    history_limitations = [
        item for item in report["scan"]["limitations"]
        if item["platform"] == "Secret history"
    ]
    assert len(history_limitations) == 1
    assert "disabled" in history_limitations[0]["reason"]
    assert "deleted-secret coverage is incomplete" in history_limitations[0]["reason"]
    assert report["scan"]["status"] == "partial"


def test_git_history_commit_cap_marks_report_partial(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "SecGuard Test"], check=True)
    source = tmp_path / "app.py"
    source.write_text("value = 1\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "first"], check=True)
    source.write_text("value = 2\n")
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qam", "second"], check=True)
    monkeypatch.setattr(code_secrets, "HISTORY_COMMITS", 1)

    report = scan_repository(
        tmp_path,
        {"name": "acme/history", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
        secret_history=True,
    )
    history = report["scan"]["coverage"]["git_history"]
    assert history["status"] == "partial"
    assert history["commit_limit"] == 1
    assert any(item["platform"] == "Secret history" for item in report["scan"]["limitations"])


def test_repository_traversal_skips_symlinked_files_and_directories(tmp_path):
    root = tmp_path / "repo"
    external = tmp_path / "external"
    root.mkdir()
    external.mkdir()
    (external / "secret.py").write_text("value = 1\n")
    try:
        (root / "linked.py").symlink_to(external / "secret.py")
        (root / "vendor").symlink_to(external, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this runner")

    assert list(iter_files(root)) == []


def test_repository_directory_depth_limit_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(manifests, "MAX_REPOSITORY_DEPTH", 1)
    nested = tmp_path / "one" / "two"
    nested.mkdir(parents=True)
    (nested / "requirements.txt").write_text("flask==3.1.0\n")
    with pytest.raises(manifests.RepositoryScanLimitError, match="maximum directory depth"):
        scan_repository(
            tmp_path,
            {"name": "acme/deep", "provider": "github"},
            fetch=fake_fetch,
            post=fake_post,
            today=TODAY,
        )


def test_git_history_timeout_marks_scan_partial(repo, monkeypatch):
    class SlowProcess:
        def __init__(self):
            self.killed = False
            self.stdout = self._lines()

        def _lines(self):
            time.sleep(0.03)
            yield ""

        def kill(self):
            self.killed = True

        def poll(self):
            return -9 if self.killed else None

        def wait(self):
            return -9 if self.killed else 0

    process = SlowProcess()
    monkeypatch.setattr(
        code_secrets,
        "_git_history_info",
        lambda _root, max_commits=1000: {"status": "available", "shallow": False, "commit_count": 1},
    )
    monkeypatch.setattr(code_secrets, "_git_log", lambda _root, max_commits=1000: process)
    monkeypatch.setattr(code_secrets, "HISTORY_SECONDS", 0.001)

    report = scan_repository(
        repo,
        {"name": "acme/demo", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
        secret_history=True,
    )
    history = report["scan"]["coverage"]["git_history"]
    assert history["status"] == "partial"
    assert history["timed_out"] is True
    assert report["scan"]["status"] == "partial"


@pytest.mark.parametrize("status", ["failed", "cancelled", "unsupported"])
def test_failed_cancelled_and_unsupported_reports_are_rejected(client, report, status):
    invalid = {**report, "scan": {**report["scan"], "status": status}}
    response = client.post("/api/repository/scans", json=invalid)
    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "The upload is not a valid SecGuard repository report. "
        "Generate it with 'python -m backend.repository scan'."
    )


def test_typosquat_signal_survives_sparse_registry_metadata_with_provenance(tmp_path):
    (tmp_path / "requirements.txt").write_text("reqeusts==1.0.0\n", encoding="utf-8")
    report = scan_repository(
        tmp_path,
        {"name": "acme/lookalike", "provider": "github"},
        fetch=lambda _url: None,
        post=lambda _url, _payload: {"results": [{"vulns": []}]},
        today=TODAY,
    )
    finding = next(item for item in report["findings"] if item["rule_id"] == "REPO-SUP-001")
    assert finding["confidence"] == "tentative"
    assert finding["evidence"]["observed_at"] == TODAY.isoformat()
    assert finding["evidence"]["metadata_sources"]["registry"] is None


def test_repository_supply_chain_suppression_is_expiring_and_reported(tmp_path):
    import json

    (tmp_path / "requirements.txt").write_text("reqeusts==1.0.0\n", encoding="utf-8")
    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "supply-chain.json").write_text(json.dumps({
        "version": 1,
        "suppressions": [{
            "ecosystem": "pypi",
            "package": "reqeusts",
            "rules": ["REPO-SUP-001"],
            "reason": "Security team reviewed this private mirror package.",
            "expires": "2026-12-31",
        }],
    }), encoding="utf-8")
    report = scan_repository(
        tmp_path,
        {"name": "acme/lookalike", "provider": "github"},
        fetch=lambda _url: None,
        post=lambda _url, _payload: {"results": [{"vulns": []}]},
        today=TODAY,
    )
    assert not any(item["rule_id"] == "REPO-SUP-001" for item in report["findings"])
    suppressed = report["supply_chain"]["suppressed_findings"]
    assert suppressed[0]["rule_id"] == "REPO-SUP-001"
    assert suppressed[0]["expires"] == "2026-12-31"


def test_benign_related_package_names_are_not_typosquat_findings():
    assert typosquat_target(PYPI, "requests-toolbelt") is None
    assert typosquat_target(NPM, "expressive") is None
    assert typosquat_target(NPM, "@types/react") is None


def test_scan_report_preserves_license_provenance_and_policy_outcomes(repo):
    policy_dir = repo / ".secguard"
    policy_dir.mkdir()
    (policy_dir / "license-policy.json").write_text(json.dumps({
        "version": 1,
        "default": "allow",
        "rules": [{
            "id": "repo-deny-strong-copyleft",
            "scope": "repository",
            "target": "acme/demo",
            "outcome": "deny",
            "categories": ["strong-copyleft"],
            "reason": "Strong copyleft requires approval for this repository.",
        }],
        "exceptions": [],
    }), encoding="utf-8")
    report = scan_repository(
        repo,
        {"name": "acme/demo", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
    )
    dependencies = {item["name"]: item for item in report["dependencies"]}
    blocked = dependencies["oldlib"]
    unknown = dependencies["reqeusts"]

    assert all((
        blocked["license_raw"] == "GPL-3.0-only",
        blocked["license_spdx"] == "GPL-3.0-only",
        blocked["license_provenance"]["source"] == "https://pypi.org",
        blocked["license_provenance"]["observed_at"] == TODAY.isoformat(),
        blocked["license_policy"]["outcome"] == "deny",
        unknown["license_policy"]["status"] == "review_required",
        report["license_policy"]["violations"] >= 1,
        report["license_policy"]["review_required"] >= 1,
        any(item["rule_id"] == "REPO-LIC-007" for item in report["findings"]),
    ))


def test_scan_excludes_fixture_manifests_from_inventory_and_coverage_but_nested_root_is_scanned(tmp_path):
    (tmp_path / "app.py").write_text("def main():\\n    return 1\\n")
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"express": "4.20.0"}
    }))
    fixture = tmp_path / "tests" / "fixtures" / "repositories" / "elixir"
    fixture.mkdir(parents=True)
    (fixture / "package.json").write_text(json.dumps({
        "dependencies": {"fixture-only": "1.0.0"}
    }))
    (fixture / "mix.exs").write_text("defmodule Fixture.MixProject do\\nend\\n")

    report = scan_repository(
        tmp_path,
        {"name": "acme/secguard", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
        exclude_paths=("tests/fixtures/repositories",),
    )

    assert {item["name"] for item in report["dependencies"]} == {"express"}
    assert report["scan"]["coverage"]["unsupported_manifests"] == 0
    assert not any("tests/fixtures/repositories" in item["path"] for item in report["scan"]["limitations"])

    nested_report = scan_repository(
        fixture,
        {"name": "acme/elixir-fixture", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
    )
    assert nested_report["scan"]["status"] == "partial"
    assert nested_report["scan"]["coverage"]["unsupported_manifests"] == 1


def test_oversized_source_file_marks_repository_scan_partial(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.repository.code_security.MAX_SOURCE_BYTES", 10)
    (tmp_path / "app.py").write_text("print('hello world')\\n")

    report = scan_repository(tmp_path, {"name": "acme/oversized-source"})

    coverage = report["scan"]["coverage"]["source_security"]
    assert report["scan"]["status"] == "partial"
    assert coverage["status"] == "partial"
    assert coverage["files_skipped"] == 1
    assert coverage["max_file_bytes"] == 10
    assert coverage["skipped_paths"] == ["app.py"]
    assert any(
        item["platform"] == "Source security" and "were skipped" in item["reason"]
        for item in report["scan"]["limitations"]
    )


def test_application_sboms_mark_partial_scan_completeness_and_limitations(report):
    bom = cyclonedx(report)
    properties = {
        item["name"]: item["value"]
        for item in bom["metadata"]["properties"]
    }
    assert properties["secguard:scan-status"] == "partial"
    assert properties["secguard:scan-complete"] == "false"
    assert int(properties["secguard:scan-limitations-count"]) > 0

    document = spdx(report)
    annotation = document["annotations"][0]
    assert annotation["annotationType"] == "OTHER"
    assert "status: partial" in annotation["comment"]
    assert "complete: false" in annotation["comment"]
    assert "must not be interpreted as a complete component inventory" in annotation["comment"]


def test_application_sboms_fail_closed_when_scan_provenance_is_missing():
    report = {"repository": {"name": "acme/unknown"}, "dependencies": []}

    bom = cyclonedx(report)
    properties = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert properties["secguard:scan-status"] == "unknown"
    assert properties["secguard:scan-complete"] == "false"

    annotation = spdx(report)["annotations"][0]
    assert "status: unknown" in annotation["comment"]
    assert "complete: false" in annotation["comment"]


def test_repository_scan_report_includes_execution_duration(repo):
    report = scan_repository(
        repo,
        {"name": "acme/demo", "provider": "github"},
        fetch=fake_fetch,
        post=fake_post,
        today=TODAY,
        secret_history=True,
    )
    assert type(report["scan"]["duration_ms"]) is int
    assert 0 <= report["scan"]["duration_ms"] <= 3_600_000


def test_repository_upload_response_exposes_terminal_scan_telemetry(client, report):
    response = client.post("/api/repository/scans", json=report)
    assert response.status_code == 201
    body = response.get_json()
    assert body["scan_status"] in {"completed", "partial"}
    assert type(body["scan_duration_ms"]) is int
    assert body["scan_id"]
    assert response.headers["X-SecGuard-Scan-Outcome"] == body["scan_status"]
    assert response.headers["X-SecGuard-Scan-ID"] == body["scan_id"]


def test_source_coverage_ledger_mismatch_keeps_scan_partial():
    from backend.repository.scanner import _source_security_reasons

    reasons = _source_security_reasons({
        "source_files_eligible": 4,
        "source_files_analysed": 2,
        "source_files_skipped": 1,
        "files_skipped": 1,
        "source_analysis_errors": [],
        "archive_errors": [],
    })

    assert any("4 eligible file(s)" in reason and "unaccounted inputs" in reason for reason in reasons)


def test_source_coverage_ledger_accepts_explicitly_accounted_inputs():
    from backend.repository.scanner import _source_security_reasons

    reasons = _source_security_reasons({
        "source_files_eligible": 4,
        "source_files_analysed": 3,
        "source_files_skipped": 1,
        "files_skipped": 1,
        "source_analysis_errors": [],
        "archive_errors": [],
    })

    assert not any("ledger mismatch" in reason for reason in reasons)
