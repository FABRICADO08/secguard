import pytest

from backend.recommendations.engine import build_recommendations
from backend.recommendations.generic import clean_action


def finding(
    rule_id,
    recommendation,
    severity="medium",
    finding_id="f1",
    **overrides,
):
    value = {
        "id": finding_id,
        "rule_id": rule_id,
        "recommendation": recommendation,
        "category": "authorization",
        "severity": severity,
        "confidence": "confirmed",
        "platform": "Generic",
        "location": "https://app.example.test/account",
        "evidence": {},
        "references": [],
        "risk": {"score": 50},
    }
    value.update(overrides)
    return value


def dependency_finding(action, package, target, breaking):
    return finding(
        "REPO-DEP-001",
        action,
        severity="high",
        evidence={
            "package": package,
            "upgrade_to": target,
            "breaking_upgrade": breaking,
        },
    )


def recommendation_with_fix(items, available):
    for item in items:
        if bool(item["smallest_safe_fix"]) is available:
            return item
    raise AssertionError("Expected recommendation fix availability was not found")


def test_identical_recommendations_are_collapsed_and_keep_scope():
    recommendations = build_recommendations(
        [
            finding("MXSEC-101", "Restrict delete access.", finding_id="a"),
            finding(
                "MXSEC-101",
                "Restrict delete access.",
                finding_id="b",
                location="Customer/Order",
            ),
        ]
    )

    assert len(recommendations) == 1
    assert recommendations[0]["finding_count"] == 2
    assert recommendations[0]["guidance_source"] == "mendix-rule-catalogue"
    assert recommendations[0]["finding_ids"] == ["a", "b"]
    assert len(recommendations[0]["affected_scope"]) == 2
    assert recommendations[0]["verification_step"]["method"] == "mendix-model-rescan-and-role-tests"


def test_one_rule_can_emit_distinct_recommendations():
    recommendations = build_recommendations(
        [
            finding(
                "MXSEC-101",
                "Restrict delete access for the customer role.",
                severity="critical",
                finding_id="a",
            ),
            finding(
                "MXSEC-101",
                "Review which roles require create access.",
                finding_id="b",
            ),
        ]
    )

    texts = [entry["recommendation"] for entry in recommendations]
    assert len(recommendations) == 2
    assert "Restrict delete access for the customer role." in texts
    assert "Review which roles require create access." in texts


def test_findings_without_recommendation_are_retained_with_explicit_reason():
    recommendations = build_recommendations([
        finding("GEN-003", "", finding_id="missing")
    ])

    assert len(recommendations) == 1
    item = recommendations[0]
    assert item["guidance_status"] == "unavailable"
    assert item["action"] is None
    assert item["recommendation"] == ""
    assert "No reviewed" in item["guidance_unavailable_reason"]
    assert item["verification_step"]["step"]


def test_generic_placeholder_guidance_is_not_misrepresented_as_actionable():
    item = build_recommendations([
        finding(
            "GEN-004",
            "Review the finding evidence and apply the least-privilege remediation for the affected component.",
        )
    ])[0]

    assert item["guidance_status"] == "unavailable"
    assert item["guidance_source"] is None
    assert "No reviewed" in item["guidance_unavailable_reason"]


def test_recommendations_are_sorted_by_evidence_based_priority():
    low = finding(
        "GEN-001",
        "Add the missing security header.",
        severity="low",
        finding_id="low",
        risk={"score": 15},
        confidence="tentative",
    )
    critical = finding(
        "GEN-002",
        "Remove anonymous access from the administrative endpoint.",
        severity="high",
        finding_id="high",
        risk={"score": 80},
        evidence={
            "public_access": True,
            "asset_criticality": "critical",
        },
    )

    recommendations = build_recommendations([low, critical])

    assert recommendations[0]["rule_id"] == "GEN-002"
    assert recommendations[0]["priority"] == "P0"
    assert recommendations[0]["priority_label"] == "Immediate"
    assert recommendations[0]["priority_factors"]["severity"] == "high"
    assert recommendations[0]["priority_factors"]["confidence"] == "confirmed"
    assert recommendations[0]["priority_factors"]["exposure"]["confirmed"] is True
    assert recommendations[0]["priority_factors"]["asset_criticality"]["value"] == "critical"
    assert recommendations[0]["priority_factors"]["remediation_available"] is True
    assert recommendations[1]["priority"] == "P3"


def test_priority_does_not_infer_public_exposure_or_asset_criticality():
    item = build_recommendations([
        finding("GEN-005", "Add the missing security header.")
    ])[0]

    factors = item["priority_factors"]
    assert factors["exposure"]["confirmed"] is False
    assert factors["exposure"]["bonus"] == 0
    assert factors["asset_criticality"]["value"] is None
    assert factors["asset_criticality"]["bonus"] == 0


def test_smallest_safe_fix_requires_a_scanner_verified_compatible_target():
    safe = dependency_finding(
        "Upgrade requests to 2.32.4 or later.", "requests", "2.32.4", False
    )
    breaking = dependency_finding(
        "Review a major upgrade for compatibility.", "requests", "3.0.0", True
    )
    items = build_recommendations([safe, breaking])
    safe_item = recommendation_with_fix(items, True)
    breaking_item = recommendation_with_fix(items, False)

    assert safe_item["smallest_safe_fix"]["version"] == "2.32.4"
    assert safe_item["smallest_safe_fix_status"] == "evidence-based"
    assert safe_item["verification_step"]["method"] == "dependency-rescan-and-tests"
    assert breaking_item["smallest_safe_fix"] is None
    assert breaking_item["smallest_safe_fix_status"] == "not-available"
    assert "breaking" in breaking_item["smallest_safe_fix_unavailable_reason"]


def test_contradictory_rule_version_prevents_a_smallest_safe_fix():
    item = build_recommendations([
        finding(
            "REPO-DEP-001",
            "Upgrade requests to 3.0.0.",
            evidence={
                "package": "requests",
                "upgrade_to": "2.32.4",
                "breaking_upgrade": False,
            },
        )
    ])[0]

    assert item["guidance_status"] == "unavailable"
    assert item["action"] is None
    assert "different versions" in item["guidance_unavailable_reason"]
    assert item["smallest_safe_fix"] is None
    assert "different versions" in item["smallest_safe_fix_unavailable_reason"]


def test_verified_upgrade_can_supply_action_when_rule_text_is_missing():
    item = build_recommendations([
        finding(
            "REPO-DEP-001",
            "",
            evidence={
                "package": "flask",
                "upgrade_to": "3.1.1",
                "breaking_upgrade": False,
            },
        )
    ])[0]

    assert item["guidance_status"] == "actionable"
    assert item["guidance_source"] == "evidence-based-fix-resolver"
    assert "flask" in item["action"]
    assert "3.1.1" in item["action"]


def test_smallest_safe_fixes_are_not_collapsed_when_targets_differ():
    first = finding(
        "REPO-DEP-001",
        "Upgrade the affected package to the supported release.",
        finding_id="a",
        evidence={"package": "flask", "upgrade_to": "3.1.1", "breaking_upgrade": False},
    )
    second = finding(
        "REPO-DEP-001",
        "Upgrade the affected package to the supported release.",
        finding_id="b",
        evidence={"package": "requests", "upgrade_to": "2.32.4", "breaking_upgrade": False},
    )
    item = build_recommendations([first, second])[0]

    assert item["finding_count"] == 2
    assert item["smallest_safe_fix"] is None
    assert item["smallest_safe_fix_status"] == "evidence-based"
    assert len(item["smallest_safe_fixes"]) == 2
    assert len(item["verification_steps"]) == 2


def test_effort_impact_and_references_are_only_exposed_when_supported():
    item = build_recommendations([
        finding(
            "GEN-006",
            "Restrict the endpoint to authenticated users.",
            evidence={
                "estimated_effort": "medium",
                "effort_basis": "rule-authored estimate",
                "business_impact": "critical",
            },
            references=[
                {"url": "https://owasp.org/www-project-top-ten/", "title": "OWASP"},
                "http://insecure.example.test/reference",
                "javascript:alert(1)",
                "https://user:secret@example.test/private",
                "https://example.test:not-a-port/reference",
            ],
        )
    ])[0]

    assert item["effort"] == {"level": "medium", "basis": "rule-authored estimate"}
    assert item["effort_status"] == "evidence-based"
    assert item["impact"]["business_impact"] == "critical"
    assert [link["label"] for link in item["guidance_links"]] == ["OWASP"]


def test_repository_secret_and_outsystems_verification_are_specific():
    secret = build_recommendations([
        finding("REPO-SEC-006", "Rotate the credential and rewrite exposed history.")
    ])[0]
    outsystems = build_recommendations([
        finding("OSSEC-102", "Require authentication on the REST method.", platform="OutSystems")
    ])[0]

    assert secret["verification_step"]["method"] == "secret-history-rescan-and-credential-rotation"
    assert outsystems["verification_step"]["method"] == "outsystems-model-rescan-and-role-tests"


def test_generic_verification_covers_cors_and_tls_controls():
    cors = build_recommendations([
        finding("GEN-CORS-001", "Restrict allowed origins to trusted sites.")
    ])[0]
    tls = build_recommendations([
        finding("GEN-TLS-004", "Disable obsolete TLS protocol versions.", category="transport")
    ])[0]

    assert cors["verification_step"]["method"] == "cors-origin-matrix"
    assert tls["verification_step"]["method"] == "tls-rescan-and-negative-handshake-tests"


@pytest.mark.parametrize(
    ("rule_id", "expected_method"),
    [
        ("GEN-HDR-001", "http-response-and-rescan"),
        ("GEN-SES-001", "cookie-header-and-session-rescan"),
        ("GEN-CSP-001", "csp-rescan-and-browser-regression"),
        ("GEN-DEP-001", "web-dependency-rescan"),
        ("REPO-IAC-001", "iac-rescan-and-native-validation"),
        ("REPO-LIC-001", "licence-policy-rescan"),
    ],
)
def test_supported_web_and_repository_rule_families_have_verification(rule_id, expected_method):
    item = build_recommendations([
        finding(rule_id, "Apply the rule-specific remediation action.")
    ])[0]
    assert item["verification_step"]["method"] == expected_method
    assert item["verification_step"]["expected_result"]


@pytest.mark.parametrize(
    ("rule_id", "expected_method"),
    [
        ("MXSEC-202", "mendix-microflow-role-and-object-authorization-tests"),
        ("MXSEC-203", "mendix-java-action-source-review-and-tests"),
        ("MXSEC-401", "mendix-association-delete-behaviour-test"),
        ("OSSEC-104", "outsystems-secret-rescan-and-rotation"),
        ("OSSEC-105", "outsystems-sensitive-data-encryption-tests"),
        ("OSSEC-106", "outsystems-parameter-binding-regression-tests"),
        ("OSSEC-107", "outsystems-https-certificate-validation-tests"),
        ("REPO-SEC-008", "production-configuration-rescan"),
    ],
)
def test_platform_and_repository_verification_matches_finding_semantics(rule_id, expected_method):
    item = build_recommendations([
        finding(rule_id, "Apply the reviewed platform-specific remediation.")
    ])[0]
    assert item["verification_step"]["method"] == expected_method


def test_action_quality_rejects_placeholders_and_non_text_values():
    assert clean_action("TODO") == ""
    assert clean_action("Review the finding evidence.") == ""
    assert clean_action("No safe fix is available.") == ""
    assert clean_action(None) == ""
    assert clean_action({"action": "rotate secret"}) == ""
    assert clean_action("Rotate the exposed credential immediately.") == "Rotate the exposed credential immediately."
