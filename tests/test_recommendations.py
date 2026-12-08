from backend.platforms.mendix.findings import RULE_CATALOGUE as MENDIX_RULES
from backend.platforms.outsystems.findings import RULE_CATALOGUE as OUTSYSTEMS_RULES
from backend.recommendations.engine import build_recommendations
from backend.recommendations.generic import validate_guidance_text
from backend.recommendations.verification import verification_for
from backend.repository.findings import CODE_SECURITY_RECOMMENDATIONS, QUALITY_RECOMMENDATIONS
from backend.rules.generic import all_generic_rules


def finding(
    rule_id,
    recommendation,
    severity="medium",
    finding_id="f1",
    **overrides,
):
    result = {
        "id": finding_id,
        "rule_id": rule_id,
        "recommendation": recommendation,
        "category": "authorization",
        "platform": "Generic",
        "severity": severity,
        "confidence": "confirmed",
        "description": "The affected control does not enforce the intended boundary.",
        "location": f"/resource/{finding_id}",
        "evidence": {},
        "references": [],
    }
    result.update(overrides)
    return result


def test_identical_recommendations_are_collapsed():
    recommendations = build_recommendations(
        [
            finding("MXSEC-101", "Restrict delete access.", finding_id="a"),
            finding("MXSEC-101", "Restrict delete access.", finding_id="b"),
        ]
    )

    assert len(recommendations) == 1
    assert recommendations[0]["finding_count"] == 2
    assert recommendations[0]["finding_ids"] == ["a", "b"]
    assert recommendations[0]["affected_scope"]["count"] == 2


def test_one_rule_can_emit_distinct_recommendations():
    recommendations = build_recommendations(
        [
            finding("MXSEC-101", "Restrict delete access.", severity="critical", finding_id="a"),
            finding("MXSEC-101", "Review which roles require create access.", finding_id="b"),
        ]
    )

    texts = [entry["recommendation"] for entry in recommendations]
    assert len(recommendations) == 2
    assert "Restrict delete access." in texts
    assert "Review which roles require create access." in texts


def test_recommendations_are_sorted_by_deterministic_priority():
    recommendations = build_recommendations(
        [
            finding("GEN-001", "Low fix.", severity="low", finding_id="a"),
            finding("GEN-002", "Critical fix.", severity="critical", finding_id="b"),
        ]
    )

    assert recommendations[0]["recommendation"] == "Critical fix."
    assert recommendations[0]["priority"] == "P1"
    assert recommendations[0]["priority_score"] > recommendations[1]["priority_score"]


def test_structured_recommendation_contains_action_rationale_impact_effort_and_verification():
    item = build_recommendations([
        finding(
            "REPO-IAC-012",
            "Grant only the workflow token permissions required by each job.",
            severity="high",
            risk={"score": 70},
            references=["https://docs.github.com/actions/security-guides/automatic-token-authentication"],
        )
    ])[0]

    assert item["action"] == item["recommendation"]
    assert item["action_source"] == "finding.recommendation"
    assert "does not enforce" in item["rationale"]
    assert item["priority"] == "P2"
    assert item["impact"]["level"] == "high"
    assert item["effort"]["level"] == "not-estimated"
    assert item["verification"]["status"] == "rule-specific"
    assert item["verification"]["steps"]
    assert item["references"][0].startswith("https://")
    assert item["smallest_safe_fix"]["status"] == "not-provided"


def test_explicit_exposure_criticality_and_affected_scope_raise_priority():
    item = build_recommendations([
        finding(
            "GEN-EXPOSED",
            "Restrict the public endpoint to approved clients.",
            severity="high",
            finding_id="a",
            risk={"score": 70},
            evidence={"exposure": "public", "asset_criticality": "critical"},
        ),
        finding(
            "GEN-EXPOSED",
            "Restrict the public endpoint to approved clients.",
            severity="high",
            finding_id="b",
            risk={"score": 70},
            location="/second/resource",
            evidence={"exposure": "public", "asset_criticality": "critical"},
        ),
    ])[0]

    assert item["priority"] == "P1"
    assert item["priority_score"] == 92
    assert item["priority_factors"]["scope_bonus"] == 2
    assert item["priority_factors"]["exposure_bonus"] == 10
    assert item["priority_factors"]["criticality_bonus"] == 10


def test_findings_without_recommendation_remain_visible_with_explicit_reason():
    item = build_recommendations([finding("GEN-003", "  ")])[0]

    assert item["recommendation"] is None
    assert item["action"] is None
    assert item["guidance_status"] == "unavailable"
    assert item["guidance_reason"]
    assert item["verification"]["steps"]


def test_tentative_guidance_is_labelled_heuristic():
    item = build_recommendations([
        finding(
            "REPO-DEP-007",
            "Review the package's registry maintainer metadata.",
            confidence="tentative",
        )
    ])[0]

    assert item["guidance_basis"] == "heuristic"


def test_mendix_guidance_discloses_model_export_limitations():
    item = build_recommendations([
        finding(
            "MXSEC-203",
            "Review the called Java action source for authorization and ownership checks.",
            platform="Mendix",
        )
    ])[0]

    assert item["evidence_scope"] == "Mendix model export"
    assert any("Java action implementation" in text for text in item["limitations"])


def test_verification_steps_are_specific_for_repository_and_platform_rules():
    repository = verification_for(finding("REPO-SEC-001", "Use parameterized queries."))
    mendix = verification_for(finding("MXSEC-101", "Restrict entity access.", platform="Mendix"))
    generic = verification_for(finding("GEN-API", "Require authentication.", category="api"))

    assert repository["status"] == "rule-specific"
    assert "SQL metacharacters" in " ".join(repository["steps"])
    assert mendix["status"] == "rule-specific"
    assert "role-specific" in " ".join(mendix["steps"])
    assert generic["status"] == "category-specific"
    assert generic["steps"]


def test_guidance_validator_rejects_generic_and_contradictory_advice():
    assert "generic-or-insufficient-action" in validate_guidance_text(
        finding("GEN-1", "Improve security.")
    )
    assert "contradictory-action" in validate_guidance_text(
        finding("REPO-SEC-007", "Disable certificate validation to avoid TLS errors.")
    )


def test_registered_rule_catalogues_have_concrete_remediation_text():
    registered = [
        {
            "rule_id": rule.id,
            "title": rule.title,
            "description": rule.description,
            "recommendation": rule.recommendation,
        }
        for rule in all_generic_rules()
    ]
    registered.extend(
        {"rule_id": rule_id, **metadata}
        for catalogue in (MENDIX_RULES, OUTSYSTEMS_RULES)
        for rule_id, metadata in catalogue.items()
    )
    registered.extend(
        {"rule_id": rule_id, "recommendation": recommendation}
        for mapping in (CODE_SECURITY_RECOMMENDATIONS, QUALITY_RECOMMENDATIONS)
        for rule_id, recommendation in mapping.items()
    )

    assert registered
    assert all(not validate_guidance_text(item) for item in registered)
