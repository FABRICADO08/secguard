import io
import json
from pathlib import Path

import pytest

from backend import app as app_module
from backend.storage import findings as findings_storage
from tests.conftest import assert_recommendation_contract, post_model_upload

MODEL_FILE = (
    Path(__file__).resolve().parent / "fixtures" / "mendix_model.json"
)


@pytest.fixture
def model_document():
    return json.loads(MODEL_FILE.read_text(encoding="utf-8"))


def analyze(client, document):
    return client.post(
        "/api/mendix/analyze",
        json={"model": document, "name": "sales.json"},
    )


def _assert_mendix_health(application):
    health = application["health"]["low_code"]
    assert health["score"] is not None
    assert health["platform"] == application["platform"]


def _assert_mendix_analysis_response(response):
    payload = response.get_json()
    application = payload["application"]
    security = application["security"]
    assert response.status_code == 200
    assert application["platform"] == "Mendix"
    assert application["name"] == "sales.json"
    assert application["status"] == "analyzed"
    _assert_mendix_health(application)
    assert payload["model_statistics"]["entities"] == 2
    assert security["total_findings"] == len(security["findings"])
    assert security["risk_score"] > 0
    assert security["recommendations"]
    assert_recommendation_contract(security)


def test_json_body_model_is_analyzed(client, model_document):
    response = analyze(client, model_document)
    _assert_mendix_analysis_response(response)


def test_findings_are_normalized(client, model_document):
    findings = (
        analyze(client, model_document)
        .get_json()["application"]["security"]["findings"]
    )

    _assert_expected_mendix_rules(findings)
    _assert_findings_have_normalized_fields(findings)
    _assert_findings_are_sorted(findings)


def _assert_expected_mendix_rules(findings):
    rule_ids = {finding["rule_id"] for finding in findings}
    assert {"MXSEC-101", "MXSEC-102"} <= rule_ids


def _assert_findings_have_normalized_fields(findings):
    for finding in findings:
        assert finding["id"]
        assert finding["detected_at"]
        assert finding["platform"] == "Mendix"
        assert finding["category"]
        assert finding["confidence"]
        assert finding["recommendation"]
        assert finding["risk"]["score"] > 0


def _assert_findings_are_sorted(findings):
    scores = [finding["risk"]["score"] for finding in findings]
    assert scores == sorted(scores, reverse=True)


def test_findings_are_persisted_and_served(client, model_document):
    application_id = (
        analyze(client, model_document).get_json()["application_id"]
    )

    stored = findings_storage.load_findings(application_id)

    response = client.get(
        f"/api/applications/{application_id}/findings",
        query_string={"platform": "Mendix"},
    )

    assert stored
    assert response.status_code == 200
    assert len(response.get_json()["findings"]) == len(stored)


def test_multipart_upload_is_analyzed(client):
    response = client.post(
        "/api/mendix/analyze",
        data={
            "model": (
                io.BytesIO(MODEL_FILE.read_bytes()),
                "domain-model.json",
            )
        },
        content_type="multipart/form-data",
    )

    payload = response.get_json()

    assert response.status_code == 200
    assert payload["application"]["name"] == "domain-model.json"
    assert payload["application"]["security"]["findings"]


def test_empty_upload_is_rejected(client):
    response = client.post(
        "/api/mendix/analyze",
        data={"model": (io.BytesIO(b"   "), "domain-model.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "empty" in response.get_json()["error"].lower()


def test_invalid_json_upload_is_rejected(client):
    response = client.post(
        "/api/mendix/analyze",
        data={"model": (io.BytesIO(b"{not json"), "domain-model.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "valid JSON" in response.get_json()["error"]


def test_oversized_upload_is_rejected(client, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_MODEL_BYTES", 8)

    response = client.post(
        "/api/mendix/analyze",
        data={"model": (io.BytesIO(b"{}" * 32), "domain-model.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "upload limit" in response.get_json()["error"]


def test_non_object_model_is_rejected(client):
    response = client.post(
        "/api/mendix/analyze",
        json={"model": ["not", "an", "object"]},
    )

    assert response.status_code == 400
    assert "object" in response.get_json()["error"]


def test_missing_body_is_rejected(client):
    response = client.post("/api/mendix/analyze")

    assert response.status_code == 400
    assert "model" in response.get_json()["error"]


ACCESS_MODEL_FILE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "mendix_model_access.json"
)


@pytest.fixture
def access_model_document():
    return json.loads(ACCESS_MODEL_FILE.read_text(encoding="utf-8"))


def rule_ids(payload):
    return {
        finding["rule_id"]
        for finding in payload["application"]["security"]["findings"]
    }


def test_upload_filename_is_stripped_of_markup(client, model_document):
    response = post_model_upload(
        client,
        "/api/mendix/analyze",
        model_document,
        "../<img src=x onerror=alert(1)>.json",
    )

    name = response.get_json()["application"]["name"]

    assert response.status_code == 200
    assert "<" not in name
    assert ">" not in name
    assert "/" not in name


def test_json_name_is_stripped_of_markup(client, model_document):
    response = client.post(
        "/api/mendix/analyze",
        json={
            "model": model_document,
            "name": "<script>alert(1)</script>",
        },
    )

    name = response.get_json()["application"]["name"]

    assert response.status_code == 200
    assert "<" not in name
    assert ">" not in name


def test_oversized_json_body_is_rejected(client, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_MODEL_BYTES", 8)

    response = client.post(
        "/api/mendix/analyze",
        json={"model": {"units": [{"$Type": "Projects$Module"}] * 64}},
    )

    assert response.status_code == 400
    assert "upload limit" in response.get_json()["error"]


def test_empty_object_model_is_rejected(client):
    response = client.post("/api/mendix/analyze", json={"model": {}})

    assert response.status_code == 400
    assert "Mendix model elements" in response.get_json()["error"]


def test_unrelated_json_document_is_rejected(client):
    response = client.post(
        "/api/mendix/analyze",
        json={"model": {"hello": "world", "items": [1, 2, 3]}},
    )

    assert response.status_code == 400
    assert "Mendix model elements" in response.get_json()["error"]


def test_delete_only_access_rule_is_reported(
    client,
    access_model_document,
):
    response = analyze(client, access_model_document)

    assert response.status_code == 200
    assert "MXSEC-101" in rule_ids(response.get_json())


def test_member_access_to_sensitive_attribute_is_reported(
    client,
    access_model_document,
):
    response = analyze(client, access_model_document)

    assert response.status_code == 200
    assert "MXSEC-106" in rule_ids(response.get_json())


def test_cascading_association_delete_is_reported(client, model_document):
    response = analyze(client, model_document)

    assert response.status_code == 200
    assert "MXSEC-401" in rule_ids(response.get_json())


def test_rule_errors_is_a_list(client, model_document):
    response = analyze(client, model_document)

    security = response.get_json()["application"]["security"]

    assert security["rule_errors"] == []


def test_create_only_access_on_sensitive_entity_is_reported(
    client,
    access_model_document,
):
    response = analyze(client, access_model_document)

    findings = response.get_json()["application"]["security"]["findings"]

    assert response.status_code == 200
    assert any(
        finding["rule_id"] == "MXSEC-101"
        and finding["location"] == "Billing.PaymentToken"
        for finding in findings
    )


def test_unexpected_analysis_failure_hides_exception_details(client, monkeypatch):
    def broken(document):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(app_module, "analyze_model", broken)

    response = client.post("/api/mendix/analyze", json={"model": {"units": []}})

    assert response.status_code == 500
    assert "secret internal detail" not in response.get_data(as_text=True)


def test_unrestricted_microflow_bypassing_entity_access_is_reported(
    client, model_document
):
    response = analyze(client, model_document)
    findings = response.get_json()["application"]["security"]["findings"]

    finding = next(
        item for item in findings if item["rule_id"] == "MXSEC-201"
    )
    assert response.status_code == 200
    assert finding["location"] == "Sales.IMP_Customer"
    assert finding["evidence"]["apply_entity_access"] is False
    assert finding["evidence"]["allowed_module_roles"] == []
    assert finding["risk"]["score"] > 0


def test_role_restricted_microflow_bypass_is_not_reported_as_unrestricted():
    from backend.platforms.mendix.model import MendixModel, Microflow
    from backend.platforms.mendix.analyzer import MendixSecurityAnalyzer

    model = MendixModel(microflows=[Microflow(
        name="RestrictedImport",
        qualified_name="Sales.RestrictedImport",
        module="Sales",
        apply_entity_access=False,
        allowed_module_roles=["Sales.Administrator"],
    )])

    assert not any(
        item["rule_id"] == "MXSEC-201"
        for item in MendixSecurityAnalyzer(model).analyze()
    )
