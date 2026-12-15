import io
import json
from pathlib import Path

import pytest

from backend import app as app_module
from backend.config import settings
from backend.platforms.outsystems.findings import (
    RULE_CATALOGUE as OUTSYSTEMS_RULE_CATALOGUE,
)
from backend.storage import findings as findings_storage
from tests.conftest import assert_recommendation_contract, post_model_upload

MODEL_FILE = (
    Path(__file__).resolve().parent / "fixtures" / "outsystems_model.json"
)


@pytest.fixture
def model_document():
    return json.loads(MODEL_FILE.read_text(encoding="utf-8"))


def analyze(client, document):
    return client.post(
        "/api/outsystems/analyze",
        json={"model": document, "name": "portal.json"},
    )


def findings_of(response):
    return response.get_json()["application"]["security"]["findings"]


def rule_ids(response):
    return {finding["rule_id"] for finding in findings_of(response)}


def locations(response, rule_id):
    return {
        finding["location"]
        for finding in findings_of(response)
        if finding["rule_id"] == rule_id
    }


def _assert_outsystems_health(application):
    health = application["health"]["low_code"]
    assert health["score"] is not None
    assert health["platform"] == application["platform"]


def _assert_outsystems_model_coverage(application):
    model = application["model"]
    assert model["coverage"]["status"] == "complete"
    assert model["coverage"]["modules_complete"] == 1
    assert model["coverage"]["modules_partial"] == 0
    module = model["modules"][0]
    assert module["collection_coverage"]["entities"]["status"] == "complete"
    assert module["collection_coverage"]["queries"]["status"] == "complete"
    assert module["construct_counts"]["entities"] >= 1


def _assert_outsystems_security_response(payload, security):
    assert security["total_findings"] == len(security["findings"])
    assert security["risk_score"] > 0
    assert security["recommendations"]
    assert_recommendation_contract(security)
    assert payload["model_statistics"]["entities"] == 2
    assert payload["model_statistics"]["rest_methods"] == 2


def _assert_outsystems_analysis_response(response):
    payload = response.get_json()
    application = payload["application"]
    security = application["security"]
    assert response.status_code == 200
    assert application["platform"] == "OutSystems"
    assert application["name"] == "portal.json"
    assert application["status"] == "analyzed"
    _assert_outsystems_model_coverage(application)
    _assert_outsystems_health(application)
    _assert_outsystems_security_response(payload, security)


def test_partial_export_is_not_presented_as_a_complete_scan(client, model_document):
    del model_document["modules"][0]["queries"]

    response = analyze(client, model_document)
    application = response.get_json()["application"]
    module = application["model"]["modules"][0]

    assert response.status_code == 200
    assert application["status"] == "partial"
    assert application["model"]["coverage"]["status"] == "partial"
    assert module["coverage_status"] == "partial"
    assert module["collection_coverage"]["queries"]["status"] == "not_provided"
    assert "module_CustomerPortal_collection_queries_not_provided" in module["coverage_limitations"]
    assert response.headers["X-SecGuard-Scan-Outcome"] == "partial"


def test_json_body_model_is_analyzed(client, model_document):
    response = analyze(client, model_document)
    _assert_outsystems_analysis_response(response)


def test_representative_fixture_validates_roles_and_entity_permissions(client, model_document):
    response = analyze(client, model_document)
    model = response.get_json()["application"]["model"]

    assert response.status_code == 200
    assert model["roles"] == ["Customer", "Agent"]
    customer = next(
        entity for entity in model["entities"]
        if entity["qualified_name"] == "CustomerPortal.Customer"
    )
    assert customer["access_rules"] == [
        {"role": "Agent", "read": True, "create": True, "update": True, "delete": False},
        {"role": "Anonymous", "read": True, "create": False, "update": False, "delete": False},
    ]
    assert locations(response, "OSSEC-108") == set()
    assert locations(response, "OSSEC-109") == {"CustomerPortal.Customer"}


def test_representative_fixture_validates_rest_authentication_and_roles(client, model_document):
    response = analyze(client, model_document)
    model = response.get_json()["application"]["model"]
    rest_methods = {
        item["qualified_name"]: item
        for item in model["rest_methods"]
    }

    assert response.status_code == 200
    assert rest_methods["CustomerPortal.CustomerApi.ListCustomers"]["authentication"] == "None"
    assert rest_methods["CustomerPortal.CustomerApi.UpdateCustomer"]["roles"] == ["Agent"]
    assert locations(response, "OSSEC-102") == {
        "CustomerPortal.CustomerApi.ListCustomers",
    }


def test_representative_fixture_validates_query_inline_parameter_analysis(client, model_document):
    response = analyze(client, model_document)
    model = response.get_json()["application"]["model"]
    queries = {item["qualified_name"]: item for item in model["queries"]}

    assert response.status_code == 200
    assert queries["CustomerPortal.SearchCustomers"]["inline_parameters"] == ["OrderBy"]
    assert queries["CustomerPortal.CountInvoices"]["inline_parameters"] == []
    assert locations(response, "OSSEC-106") == {"CustomerPortal.SearchCustomers"}

def test_findings_are_normalized(client, model_document):
    findings = findings_of(analyze(client, model_document))

    _assert_findings_have_normalized_fields(findings, "OutSystems")
    _assert_findings_are_sorted(findings)


def _assert_findings_have_normalized_fields(findings, platform):
    for finding in findings:
        assert finding["id"]
        assert finding["detected_at"]
        assert finding["platform"] == platform
        assert finding["category"]
        assert finding["confidence"]
        assert finding["recommendation"]
        assert finding["risk"]["score"] > 0


def _assert_findings_are_sorted(findings):
    scores = [finding["risk"]["score"] for finding in findings]
    assert scores == sorted(scores, reverse=True)


def test_unprotected_screen_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-101") == {
        "CustomerPortal.Login",
        "CustomerPortal.AgentConsole",
    }


def test_unauthenticated_rest_method_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-102") == {
        "CustomerPortal.CustomerApi.ListCustomers",
    }


def test_public_writable_entity_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-103") == {"CustomerPortal.Customer"}


def test_secret_site_property_default_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-104") == {
        "CustomerPortal.BillingApiKey",
    }

    finding = next(
        item for item in findings_of(response) if item["rule_id"] == "OSSEC-104"
    )
    assert finding["confidence"] == "tentative"


def test_secret_value_is_not_stored_in_the_model(client, model_document):
    payload = analyze(client, model_document).get_json()

    stored = json.dumps(payload["application"]["model"])

    assert "sk-example-not-a-real-key" not in stored


def test_unencrypted_sensitive_attributes_are_reported(
    client,
    model_document,
):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-105") == {
        "CustomerPortal.Customer.Email",
        "CustomerPortal.Customer.ApiKey",
    }
    findings = [
        item for item in findings_of(response) if item["rule_id"] == "OSSEC-105"
    ]
    assert all(item["confidence"] == "tentative" for item in findings)


def test_inline_sql_parameter_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-106") == {
        "CustomerPortal.SearchCustomers",
    }


def test_plain_http_consumed_api_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert locations(response, "OSSEC-107") == {"CustomerPortal.BillingApi"}


def test_findings_are_persisted_and_served(client, model_document):
    application_id = (
        analyze(client, model_document).get_json()["application_id"]
    )

    stored = findings_storage.load_findings(application_id)

    response = client.get(
        f"/api/applications/{application_id}/findings",
        query_string={"platform": "OutSystems"},
    )

    assert stored
    assert response.status_code == 200
    assert len(response.get_json()["findings"]) == len(stored)


def test_multipart_upload_is_analyzed(client):
    response = client.post(
        "/api/outsystems/analyze",
        data={
            "model": (
                io.BytesIO(MODEL_FILE.read_bytes()),
                "portal-export.json",
            )
        },
        content_type="multipart/form-data",
    )

    payload = response.get_json()

    assert response.status_code == 200
    assert payload["application"]["name"] == "portal-export.json"
    assert payload["application"]["security"]["findings"]


def test_upload_filename_is_stripped_of_markup(client, model_document):
    response = post_model_upload(
        client,
        "/api/outsystems/analyze",
        model_document,
        "../<img src=x onerror=alert(1)>.json",
    )

    name = response.get_json()["application"]["name"]

    assert response.status_code == 200
    assert "<" not in name
    assert ">" not in name
    assert "/" not in name


def test_invalid_json_upload_is_rejected(client):
    response = client.post(
        "/api/outsystems/analyze",
        data={"model": (io.BytesIO(b"{not json"), "portal.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "valid JSON" in response.get_json()["error"]


def test_oversized_upload_is_rejected(client, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_MODEL_BYTES", 8)

    response = client.post(
        "/api/outsystems/analyze",
        data={"model": (io.BytesIO(b"{}" * 32), "portal.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "upload limit" in response.get_json()["error"]


def test_empty_object_model_is_rejected(client):
    response = client.post("/api/outsystems/analyze", json={"model": {}})

    assert response.status_code == 400
    assert "OutSystems model elements" in response.get_json()["error"]


def test_unrelated_json_document_is_rejected(client):
    response = client.post(
        "/api/outsystems/analyze",
        json={"model": {"hello": "world", "items": [1, 2, 3]}},
    )

    assert response.status_code == 400
    assert "OutSystems model elements" in response.get_json()["error"]


def test_non_object_model_is_rejected(client):
    response = client.post(
        "/api/outsystems/analyze",
        json={"model": ["not", "an", "object"]},
    )

    assert response.status_code == 400
    assert "object" in response.get_json()["error"]


def test_missing_body_is_rejected(client):
    response = client.post("/api/outsystems/analyze")

    assert response.status_code == 400
    assert "model" in response.get_json()["error"]


def test_endpoint_requires_the_configured_token(
    client,
    model_document,
    monkeypatch,
):
    monkeypatch.setattr(settings, "API_TOKEN", "secret-token")

    unauthenticated = analyze(client, model_document)

    authenticated = client.post(
        "/api/outsystems/analyze",
        json={"model": model_document},
        headers={"X-API-Key": "secret-token"},
    )

    assert unauthenticated.status_code == 401
    assert authenticated.status_code == 200


def test_stored_application_keeps_the_outsystems_statistics(
    client,
    model_document,
):
    created = analyze(client, model_document)
    application_id = created.get_json()["application_id"]

    reloaded = client.get(f"/api/applications/{application_id}")

    assert (
        reloaded.get_json()["model_statistics"]
        == created.get_json()["model_statistics"]
    )
    assert reloaded.get_json()["model_statistics"]["screens"] == 3


def test_rule_catalogue_includes_the_outsystems_rules(client):
    rules = client.get("/api/rules").get_json()["rules"]

    outsystems = {
        rule["id"] for rule in rules if rule["platform"] == "OutSystems"
    }

    assert outsystems == set(OUTSYSTEMS_RULE_CATALOGUE)
    assert any(rule["platform"] == "Mendix" for rule in rules)
    assert any(rule["platform"] == "Generic" for rule in rules)



def test_anonymous_entity_write_access_has_a_distinct_finding(client):
    document = {
        "modules": [{
            "name": "Core",
            "entities": [{
                "name": "Customer",
                "public": True,
                "exposeReadOnly": False,
                "rolePermissions": {
                    "Anonymous": {"read": True, "create": True, "update": True}
                },
            }],
        }]
    }
    response = analyze(client, document)

    assert locations(response, "OSSEC-108") == {"Core.Customer"}
    finding = next(
        item for item in findings_of(response) if item["rule_id"] == "OSSEC-108"
    )
    assert finding["evidence"]["roles"] == ["Anonymous"]


def test_authenticated_entity_write_role_does_not_trigger_anonymous_rule(client):
    document = {
        "Modules": [{
            "Name": "Core",
            "Entities": [{
                "Name": "Customer",
                "Public": True,
                "ExposeReadOnly": False,
                "AccessRules": [{
                    "Role": "Agent",
                    "Permissions": {"Read": True, "Update": True},
                }],
            }],
        }]
    }
    response = analyze(client, document)

    assert locations(response, "OSSEC-108") == set()


def test_soap_method_without_authentication_is_reported_even_with_roles(client):
    document = {
        "modules": [{
            "name": "Core",
            "exposedSoapWebServices": [{
                "name": "CustomerService",
                "authentication": "None",
                "roles": ["Agent"],
                "operations": [{"name": "GetCustomer"}],
            }],
        }]
    }
    response = analyze(client, document)

    payload = response.get_json()
    assert locations(response, "OSSEC-102") == {
        "Core.CustomerService.GetCustomer"
    }
    assert payload["model_statistics"]["soap_methods"] == 1
    assert payload["model_statistics"]["rest_methods"] == 0
    assert payload["application"]["model"]["soap_methods"][0]["protocol"] == "SOAP"


def test_safe_secret_site_property_defaults_are_not_reported(client):
    document = {
        "modules": [{
            "name": "Core",
            "siteProperties": [
                {"name": "ApiKey", "defaultValue": "replace-me"},
                {"name": "ApiKey", "defaultValue": "${API_KEY}"},
                {"name": "TokenExpiryMinutes", "defaultValue": "30"},
            ],
        }]
    }
    response = analyze(client, document)

    assert locations(response, "OSSEC-104") == set()


def test_partial_export_is_reported_and_application_is_not_marked_clean(client):
    response = analyze(client, {"formatVersion": "1", "modules": [{"name": "Core"}]})
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["application"]["status"] == "partial"
    assert payload["application"]["model"]["export_diagnostics"]["status"] == "partial"
    assert payload["application"]["model"]["export_diagnostics"]["warnings"]


def test_unsupported_export_version_is_actionable(client):
    response = analyze(
        client,
        {"formatVersion": "99", "modules": [{"name": "Core", "entities": []}]},
    )

    assert response.status_code == 400
    assert "Unsupported OutSystems export format version" in response.get_json()["error"]
    assert "Supported format versions" in response.get_json()["error"]


def test_anonymous_read_of_sensitive_public_entity_attributes_is_reported(client):
    document = {
        "modules": [{
            "name": "Core",
            "entities": [{
                "name": "Customer",
                "public": True,
                "exposeReadOnly": True,
                "attributes": [
                    {"name": "Email", "dataType": "Email"},
                    {"name": "NationalId", "dataType": "Text"},
                ],
                "accessRules": {
                    "Anonymous": {"read": True},
                },
            }],
        }]
    }
    response = analyze(client, document)
    finding = next(
        item for item in findings_of(response) if item["rule_id"] == "OSSEC-109"
    )

    assert finding["severity"] == "high"
    assert finding["confidence"] == "tentative"
    assert finding["evidence"]["roles"] == ["Anonymous"]
    assert finding["evidence"]["sensitive_attributes"] == [
        "Core.Customer.Email",
        "Core.Customer.NationalId",
    ]


def test_authenticated_read_of_sensitive_public_entity_does_not_trigger_anonymous_rule(client):
    document = {
        "modules": [{
            "name": "Core",
            "entities": [{
                "name": "Customer",
                "public": True,
                "attributes": [{"name": "Email", "dataType": "Email"}],
                "accessRules": {"Agent": {"read": True}},
            }],
        }]
    }

    assert locations(analyze(client, document), "OSSEC-109") == set()


def _credential_site_property_document(credential):
    return {
        "modules": [{
            "name": "Core",
            "siteProperties": [
                {"name": "IntegrationMode", "defaultValue": credential},
                {"name": "TokenExpiryMinutes", "defaultValue": credential},
                {"name": "PageSize", "defaultValue": "50"},
            ],
        }]
    }


def _ossec_110_findings(payload):
    return [
        item for item in payload["application"]["security"]["findings"]
        if item["rule_id"] == "OSSEC-110"
    ]


def _assert_credential_site_property_findings(findings):
    assert {item["location"] for item in findings} == {
        "Core.IntegrationMode",
        "Core.TokenExpiryMinutes",
    }
    assert all(item["confidence"] == "tentative" for item in findings)
    assert all(item["evidence"]["credential_type"] == "GitHub token" for item in findings)


def _assert_credential_site_property_evidence_is_redacted(findings, payload, credential):
    assert all(item["evidence"]["evidence_redacted"] is True for item in findings)
    assert all(item["evidence"]["fingerprint"] for item in findings)
    serialized = json.dumps(payload)
    assert credential not in serialized
    assert credential not in json.dumps(findings)


def test_credential_shaped_site_property_value_is_detected_without_leaking_value(client):
    credential = "ghp_" + ("A" * 36)
    payload = analyze(client, _credential_site_property_document(credential)).get_json()
    findings = _ossec_110_findings(payload)

    _assert_credential_site_property_findings(findings)
    _assert_credential_site_property_evidence_is_redacted(findings, payload, credential)


def test_consumed_soap_api_over_http_is_reported_with_protocol(client):
    document = {
        "modules": [{
            "name": "Core",
            "consumedSoapApis": [
                {"name": "LegacyBilling", "baseUrl": "http://soap.internal/service"}
            ],
        }]
    }
    response = analyze(client, document)
    finding = next(
        item for item in findings_of(response) if item["rule_id"] == "OSSEC-107"
    )

    assert finding["evidence"]["protocol"] == "SOAP"
    assert finding["evidence"]["base_url"] == "http://soap.internal/service"
    assert response.get_json()["application"]["model"]["consumed_apis"][0]["protocol"] == "SOAP"


def test_outsystems_coverage_documentation_matches_registered_rules():
    documentation = (
        Path(__file__).resolve().parents[1] / "docs" / "outsystems-security-coverage.md"
    ).read_text(encoding="utf-8")

    for rule_id in OUTSYSTEMS_RULE_CATALOGUE:
        assert f"| {rule_id} |" in documentation
    assert "Consumed REST/SOAP APIs" in documentation
    assert "fingerprint-only" in documentation


def test_consumed_api_url_userinfo_and_query_secrets_are_redacted(client):
    document = {
        "modules": [{
            "name": "Core",
            "consumedApis": [{
                "name": "LegacyBilling",
                "protocol": "SOAP",
                "baseUrl": "http://svc:supersecret@soap.internal/service?api_key=topsecret#fragment",
            }],
        }]
    }
    payload = analyze(client, document).get_json()
    api = payload["application"]["model"]["consumed_apis"][0]
    finding = next(
        item for item in payload["application"]["security"]["findings"]
        if item["rule_id"] == "OSSEC-107"
    )
    serialized = json.dumps(payload)

    assert api["protocol"] == "SOAP"
    assert api["base_url"] == "http://soap.internal/service"
    assert finding["evidence"]["base_url"] == "http://soap.internal/service"
    assert "supersecret" not in serialized
    assert "topsecret" not in serialized
    assert "fragment" not in serialized



def test_malformed_top_level_module_collection_returns_explicit_diagnostic(client):
    response = analyze(client, {"modules": "not-a-list-or-map"})

    assert response.status_code == 400
    assert response.get_json()["error"] == (
        "OutSystems export is malformed: modules_collection_malformed. "
        "The modules collection must be a JSON array or object."
    )
