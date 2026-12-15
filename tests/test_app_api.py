import json

import pytest

from backend import app as app_module
from backend.storage import scans


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")

    app_module.app.config.update(TESTING=True)

    return app_module.app.test_client()


@pytest.fixture
def stored_application(client):
    application = {
        "id": "app-1",
        "name": "Test app",
        "requested_url": "https://app.test",
        "final_url": "https://app.test/",
        "platform": "Unknown",
        "status": "analyzed",
        "security": {
            "risk_score": 70,
            "risk_grade": "D",
            "total_findings": 2,
        },
    }

    scans.save_application(application)

    scans.save_json(
        scans.application_directory("app-1") / "findings.json",
        {
            "application_id": "app-1",
            "findings": [
                {
                    "id": "finding-1",
                    "rule_id": "GEN-HDR-001",
                    "severity": "medium",
                    "category": "configuration",
                    "platform": "Generic",
                    "title": "CSP missing",
                },
                {
                    "id": "finding-2",
                    "rule_id": "GEN-TLS-001",
                    "severity": "high",
                    "category": "transport",
                    "platform": "Generic",
                    "title": "Plain HTTP",
                },
            ],
        },
    )

    return application


def test_health(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def _has_complete_rule_metadata(rule):
    required = {
        "title", "severity", "category", "confidence", "platform",
        "description", "recommendation", "evidence",
    }
    severities = {"critical", "high", "medium", "low", "informational", "varies"}
    return (
        required <= rule.keys()
        and all(rule[field] for field in ("description", "recommendation", "evidence"))
        and rule["severity"] in severities
    )


def test_rules_catalogue_is_populated_with_complete_metadata(client):
    payload = client.get("/api/rules").get_json()
    rules = payload["rules"]

    assert payload["success"] is True
    assert len(rules) >= 20
    assert all(rule["id"] for rule in rules)
    assert all(_has_complete_rule_metadata(rule) for rule in rules)


def test_rule_ids_are_unique(client):
    ids = [rule["id"] for rule in client.get("/api/rules").get_json()["rules"]]

    assert len(ids) == len(set(ids))


def test_discover_requires_a_url(client):
    response = client.post("/api/discover", json={})

    assert response.status_code == 400
    assert response.get_json()["success"] is False


def test_unreachable_target_returns_502(client, monkeypatch, allow_local_targets):
    def unreachable(url):
        raise app_module.TargetUnreachableError(
            f"Could not connect to {url}."
        )

    monkeypatch.setattr(app_module, "fetch_application", unreachable)

    response = client.post(
        "/api/discover",
        json={"url": "http://127.0.0.1:9"},
    )

    payload = response.get_json()

    assert response.status_code == 502
    assert payload["reason"] == "unreachable"
    assert "127.0.0.1:9" in payload["error"]


def test_findings_are_returned_with_a_summary(client, stored_application):
    payload = client.get("/api/applications/app-1/findings").get_json()

    assert payload["success"] is True
    assert len(payload["findings"]) == 2
    assert payload["summary"]["highest_severity"] == "high"


def test_findings_can_be_filtered(client, stored_application):
    payload = client.get(
        "/api/applications/app-1/findings?severity=high"
    ).get_json()

    assert [finding["id"] for finding in payload["findings"]] == ["finding-2"]
    assert payload["filters"] == {"severity": "high"}


def test_single_finding_is_returned(client, stored_application):
    payload = client.get(
        "/api/applications/app-1/findings/finding-1"
    ).get_json()

    assert payload["finding"]["rule_id"] == "GEN-HDR-001"


def test_unknown_finding_returns_404(client, stored_application):
    response = client.get("/api/applications/app-1/findings/nope")

    assert response.status_code == 404


def test_findings_for_unknown_application_return_404(client):
    response = client.get("/api/applications/missing/findings")

    assert response.status_code == 404


def test_application_list_includes_risk(client, stored_application):
    applications = client.get("/api/applications").get_json()["applications"]

    assert applications[0]["risk_score"] == 70
    assert applications[0]["risk_grade"] == "D"


@pytest.fixture
def stubbed_discovery(monkeypatch):
    def stub_discovery(technologies, crawl_coverage=None):
        monkeypatch.setattr(
            app_module,
            "fetch_application",
            lambda url: {
                "requested_url": url,
                "final_url": url + "/",
                "status_code": 200,
                "response_time_ms": 12,
                "headers": {},
                "cookies": [],
                "body": "<html></html>",
            },
        )
        monkeypatch.setattr(
            app_module,
            "detect_technologies",
            lambda response: technologies,
        )
        monkeypatch.setattr(
            app_module,
            "crawl",
            lambda url, max_pages=20: {
                "pages": [],
                "links": [],
                "forms": [],
                "scripts": [],
                "pages_scanned": 1,
                "coverage": crawl_coverage or {"status": "completed", "page_limit": 20, "pages_attempted": 1, "pages_scanned": 1, "page_failures": [], "queued_pages_not_scanned": 0, "discovered_links_not_queued": 0, "truncated_links": [], "truncated_links_omitted": 0},
            },
        )
        monkeypatch.setattr(
            app_module,
            "discover_endpoints",
            lambda links, forms: [],
        )
        monkeypatch.setattr(
            app_module,
            "discover_common_api_paths",
            lambda url: [],
        )
        monkeypatch.setattr(
            app_module,
            "scan_exposed_paths",
            lambda url: [],
        )

    return stub_discovery


def test_discovery_without_mendix_is_labelled_generic(
    client,
    stubbed_discovery,
    allow_local_targets,
):
    stubbed_discovery([])

    payload = client.post(
        "/api/discover",
        json={"url": "http://127.0.0.1:8099"},
    ).get_json()

    assert payload["application"]["platform"] == "Generic"


def test_discovery_with_incomplete_crawl_is_marked_partial(
    client,
    stubbed_discovery,
    allow_local_targets,
):
    stubbed_discovery([], {
        "status": "partial",
        "page_limit": 20,
        "pages_attempted": 20,
        "pages_scanned": 18,
        "page_failures": [{"url": "http://127.0.0.1:8099/private", "reason": "Timeout"}],
        "queued_pages_not_scanned": 1,
        "discovered_links_not_queued": 1,
        "truncated_links": [],
        "truncated_links_omitted": 0,
    })

    response = client.post("/api/discover", json={"url": "http://127.0.0.1:8099"})
    payload = response.get_json()

    assert payload["application"]["status"] == "partial"
    assert payload["application"]["attack_surface"]["coverage"]["status"] == "partial"
    assert response.headers["X-SecGuard-Scan-Outcome"] == "partial"


def test_discovery_of_a_mendix_target_is_labelled_mendix(
    client,
    stubbed_discovery,
    allow_local_targets,
):
    stubbed_discovery([{"name": "Mendix", "confidence": "high"}])

    payload = client.post(
        "/api/discover",
        json={"url": "http://127.0.0.1:8099"},
    ).get_json()

    assert payload["application"]["platform"] == "Mendix"


def test_application_is_deleted_with_its_findings(client, stored_application):
    response = client.delete("/api/applications/app-1")

    assert response.status_code == 200
    assert response.get_json()["success"] is True

    assert scans.application_exists("app-1") is False
    assert not (scans.APPLICATIONS_DIR / "app-1").exists()
    assert client.get("/api/applications").get_json()["applications"] == []
    assert client.get("/api/applications/app-1/findings").status_code == 404


def test_deleting_an_unknown_application_returns_404(client):
    response = client.delete("/api/applications/missing")

    assert response.status_code == 404
    assert response.get_json()["success"] is False


def test_delete_rejects_ids_outside_the_storage_directory(
    client,
    stored_application,
    tmp_path,
):
    outsider = tmp_path / "outsider"
    outsider.mkdir()

    assert scans.delete_application("../outsider") is False
    assert outsider.exists()

    assert scans.delete_application("") is False
    assert scans.application_exists("app-1") is True


def test_portfolio_summary_describes_each_stored_system(
    client,
    stored_application,
):
    payload = client.get("/api/portfolio/summary").get_json()

    assert payload["success"] is True

    system = payload["systems"][0]

    assert system["id"] == "app-1"
    assert system["total_findings"] == 2
    assert system["rating"] == 1.9
    assert system["activity"] == {"new": 2, "existing": 0, "regressed": 0, "resolved": 0}
    assert len(payload["trend"]) == 12


def test_portfolio_summary_is_empty_without_scans(client):
    payload = client.get("/api/portfolio/summary").get_json()

    assert payload["systems"] == []
    assert payload["totals"]["findings"] == 0



def test_discovery_redacts_secret_query_values_before_return_and_persist(
    client,
    monkeypatch,
    stubbed_discovery,
    allow_local_targets,
):
    stubbed_discovery([])
    target = "http://127.0.0.1:8099/?access_token=scan-secret&mode=full"

    monkeypatch.setattr(
        app_module,
        "fetch_application",
        lambda url: {
            "requested_url": url,
            "final_url": url,
            "status_code": 200,
            "response_time_ms": 10,
            "headers": {},
            "cookies": [],
            "body": "<html></html>",
        },
    )

    response = client.post("/api/discover", json={"url": target})
    payload = response.get_json()

    assert response.status_code == 200
    assert "scan-secret" not in json.dumps(payload)

    application_id = payload["application_id"]
    stored = scans.load_application(application_id)
    assert stored["requested_url"] == (
        "http://127.0.0.1:8099/?access_token=%5BREDACTED%5D&mode=full"
    )
    assert "scan-secret" not in json.dumps(scans.list_applications())


def test_supply_chain_api_filters_and_returns_policy_evidence(client, stored_application):
    stored_application["repository"] = {
        "supply_chain": {
            "policy": {"new_package_days": 30},
            "suppressed_findings": [{
                "rule_id": "REPO-SUP-002",
                "package": "internal-lib",
                "reason": "Reviewed internal package and approved for use.",
                "expires": "2027-01-01",
            }],
        },
        "dependencies": [
            {"name": "left-pad", "ecosystem": "npm", "version": "1.0.0"},
            {"name": "requests", "ecosystem": "PyPI", "version": "2.32.0"},
        ],
    }
    stored_application["security"]["findings"] = [
        {
            "id": "risk-1",
            "rule_id": "REPO-SUP-001",
            "title": "Possible typo-squatted package",
            "severity": "high",
            "evidence": {"ecosystem": "npm", "package": "left-pad"},
        },
        {
            "id": "risk-2",
            "rule_id": "REPO-DEP-003",
            "title": "Dependency appears unmaintained",
            "severity": "medium",
            "evidence": {"ecosystem": "PyPI", "package": "requests"},
        },
        {
            "id": "vuln-1",
            "rule_id": "REPO-DEP-001",
            "title": "Known vulnerability",
            "severity": "high",
            "evidence": {"ecosystem": "npm", "package": "left-pad"},
        },
    ]
    scans.save_application(stored_application)

    response = client.get("/api/applications/app-1/supply-chain?ecosystem=npm&rule_id=REPO-SUP-001")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["policy"]["new_package_days"] == 30
    assert payload["findings"][0]["id"] == "risk-1"
    assert [item["name"] for item in payload["dependencies"]] == ["left-pad"]
    assert payload["suppressed_findings"][0]["package"] == "internal-lib"


def test_supply_chain_api_rejects_non_supply_chain_rule_filter(client, stored_application):
    stored_application["repository"] = {"dependencies": []}
    scans.save_application(stored_application)

    response = client.get("/api/applications/app-1/supply-chain?rule_id=REPO-DEP-001")

    assert response.status_code == 400


def test_portfolio_license_policy_update_is_audited_and_reevaluates_systems(
    client, stored_application, monkeypatch
):
    import backend.route_license_policies as license_policies
    from backend.storage import scans as scan_store

    monkeypatch.setattr(license_policies, "_can_edit", lambda: True)
    monkeypatch.setattr(license_policies, "_actor", lambda: "policy-admin")
    stored_application["platform"] = "Repository"
    stored_application["repository"] = {
        "repository": {"name": "acme/api"},
        "license_policy_config": {"version": 1, "default": "allow", "rules": [], "exceptions": []},
        "dependencies": [{
            "name": "copyleft-lib",
            "ecosystem": "npm",
            "version": "1.0.0",
            "license": "GPL-3.0-only",
            "license_category": "strong-copyleft",
            "scope": "transitive",
            "direct": False,
            "manifest": "package-lock.json",
        }],
        "licenses": {},
    }
    stored_application["security"] = {"findings": [], "risk_score": 0}
    scan_store.save_application(stored_application)

    response = client.put("/api/portfolio/license-policy", json={
        "version": 1,
        "default": "allow",
        "rules": [{
            "id": "portfolio-deny-gpl",
            "scope": "portfolio",
            "target": "*",
            "outcome": "deny",
            "categories": ["strong-copyleft"],
            "reason": "Strong copyleft requires legal approval before distribution.",
        }],
        "exceptions": [],
    })

    saved = scan_store.load_application("app-1")
    dependency = saved["repository"]["dependencies"][0]
    result = response.get_json()
    assert all((
        response.status_code == 200,
        result["reevaluated_systems"] == 1,
        dependency["license_policy"]["outcome"] == "deny",
        any(item["rule_id"] == "REPO-LIC-007" for item in saved["security"]["findings"]),
        result["history"][-1]["actor"] == "policy-admin",
    ))


def test_portfolio_license_policy_rejects_unowned_exceptions(client, monkeypatch):
    import backend.route_license_policies as license_policies

    monkeypatch.setattr(license_policies, "_can_edit", lambda: True)
    response = client.put("/api/portfolio/license-policy", json={
        "version": 1,
        "default": "allow",
        "rules": [],
        "exceptions": [{
            "scope": "package",
            "target": "npm:demo",
            "ecosystem": "npm",
            "package": "demo",
            "reason": "Temporary exception",
            "owner": "",
            "expires": "2027-01-01",
        }],
    })
    assert response.status_code == 400
