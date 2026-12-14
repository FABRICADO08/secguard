from backend.platforms.health import low_code_health


def test_mendix_health_uses_security_findings_and_model_area_evidence():
    result = low_code_health(
        "Mendix",
        {
            "studio_pro_version": "10.24.1",
            "model_area_coverage": {
                "domain_model": {"status": "analysed", "limitations": []},
                "microflows": {"status": "partial", "limitations": ["Unknown actions remain."]},
                "published_services": {"status": "inventory_only", "limitations": ["Service roles not analysed."]},
                "pages_and_client_actions": {"status": "not_present", "limitations": []},
            },
        },
        [{
            "id": "finding-1",
            "rule_id": "MXSEC-201",
            "title": "Microflow bypasses entity access",
            "severity": "high",
            "location": "Sales.ImportCustomers",
        }],
        {"studio_pro_version": "10.24.1", "build_status": "build_succeeded"},
    )

    assert result["score"] is not None
    assert result["status"] == "partial"
    assert result["dimensions"]["model_security"]["score"] == 80
    assert result["dimensions"]["model_security"]["drivers"][0]["rule_id"] == "MXSEC-201"
    assert result["dimensions"]["model_coverage"]["score"] == 58
    assert result["dimensions"]["platform_compatibility"]["score"] == 100
    assert result["comparison"]["allowed"] is False
    assert result["source_evidence"]["finding_count"] == 1


def test_mendix_health_does_not_invent_coverage_or_compatibility():
    result = low_code_health("Mendix", {}, [], {})

    assert result["score"] is not None
    assert result["status"] == "partial"
    assert result["dimensions"]["model_security"]["score"] == 100
    assert result["dimensions"]["model_coverage"]["score"] is None
    assert result["dimensions"]["platform_compatibility"]["score"] is None
    assert result["comparison"]["allowed"] is False


def test_outsystems_health_tracks_export_format_and_partial_diagnostics():
    complete = low_code_health(
        "OutSystems",
        {
            "modules": [{"name": "Core"}],
            "export_diagnostics": {"status": "complete", "format_version": "1.0", "warnings": []},
        },
        [],
    )
    partial = low_code_health(
        "OutSystems",
        {
            "modules": [{"name": "Core"}],
            "export_diagnostics": {
                "status": "partial",
                "format_version": "1.0",
                "warnings": ["module_Core_has_no_recognized_security_collections"],
            },
        },
        [],
    )

    assert complete["dimensions"]["model_coverage"]["score"] == 100
    assert complete["dimensions"]["model_coverage"]["status"] == "measured"
    assert complete["dimensions"]["platform_compatibility"]["score"] == 100
    assert partial["dimensions"]["model_coverage"]["score"] == 60
    assert partial["dimensions"]["model_coverage"]["status"] == "partial"
    assert partial["dimensions"]["platform_compatibility"]["score"] == 60
    assert partial["status"] == "partial"


def test_no_model_evidence_never_returns_a_measured_low_code_score():
    result = low_code_health("OutSystems", {}, [], {})

    assert result["dimensions"]["model_coverage"]["status"] == "unavailable"
    assert result["dimensions"]["platform_compatibility"]["status"] == "partial"
    assert result["status"] == "partial"
    assert result["comparison"]["allowed"] is False


def test_low_code_comparison_groups_separate_platform_versions():
    mendix = low_code_health("Mendix", {"model_area_coverage": {"entities": {"status": "analysed"}}}, [], {"studio_pro_version": "10.24.1", "build_status": "build_succeeded"})
    outsystems = low_code_health("OutSystems", {"modules": [{"name": "Core"}], "export_diagnostics": {"status": "complete", "format_version": "1", "warnings": []}}, [])

    assert mendix["comparison_group"].startswith("mendix:")
    assert outsystems["comparison_group"].startswith("outsystems:")
    assert mendix["comparison_group"] != outsystems["comparison_group"]

def test_low_code_health_penalties_clamp_scores_and_record_source_evidence():
    findings = [
        {"rule_id": "MXSEC-C", "severity": "critical", "location": "Sales.Import"},
        {"rule_id": "MXSEC-H", "severity": "high", "location": "Sales.Export"},
        {"rule_id": "MXSEC-M", "severity": "medium", "location": "Sales.List"},
        {"rule_id": "MXSEC-L", "severity": "low", "location": "Sales.Page"},
    ]
    result = low_code_health(
        "Mendix",
        {
            "studio_pro_version": "10.24.1",
            "model_area_coverage": {"domain_model": {"status": "analysed"}},
        },
        findings,
        {"studio_pro_version": "10.24.1", "build_status": "build_succeeded"},
    )

    security = result["dimensions"]["model_security"]
    assert security["score"] == 29
    assert security["evidence_count"] == 4
    assert {item["rule_id"] for item in security["drivers"]} == {
        "MXSEC-C", "MXSEC-H", "MXSEC-M", "MXSEC-L"
    }
    assert result["source_evidence"]["finding_count"] == 4
    assert result["source_evidence"]["rule_ids"] == [
        "MXSEC-C", "MXSEC-H", "MXSEC-L", "MXSEC-M"
    ]
    assert result["source_evidence"]["model_coverage_keys"] == ["domain_model"]


def test_low_code_security_score_is_clamped_at_zero():
    findings = [
        {"rule_id": f"MXSEC-C-{index}", "severity": "critical", "location": "Sales.Import"}
        for index in range(4)
    ]
    result = low_code_health("Mendix", {}, findings, {})

    assert result["dimensions"]["model_security"]["score"] == 0
    assert result["status"] == "partial"


def test_outsystems_unsupported_export_version_is_not_comparable():
    result = low_code_health(
        "OutSystems",
        {
            "modules": [{"name": "Core"}],
            "export_diagnostics": {
                "status": "complete",
                "format_version": "2.0",
                "warnings": [],
            },
        },
        [],
    )

    assert result["dimensions"]["model_coverage"]["status"] == "measured"
    assert result["dimensions"]["platform_compatibility"]["score"] == 0
    assert result["dimensions"]["platform_compatibility"]["status"] == "partial"
    assert result["status"] == "partial"
    assert result["comparison"]["allowed"] is False


def test_measured_dimension_weights_are_renormalized_but_result_stays_partial():
    from backend.platforms.health import _aggregate

    result = _aggregate({
        "model_security": {"score": 80, "status": "measured", "limitations": []},
        "model_coverage": {"score": None, "status": "unavailable", "limitations": ["No coverage inventory."]},
        "platform_compatibility": {"score": 100, "status": "measured", "limitations": []},
    })

    assert result["score"] == 86
    assert result["status"] == "partial"
    assert result["dimensions_unavailable_or_partial"] == ["model_coverage"]
    assert result["limitations"] == ["model_coverage: No coverage inventory."]


def test_low_code_grade_boundaries_are_stable():
    from backend.platforms.health import _health_grade

    assert [_health_grade(score) for score in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)] == [
        "A", "A", "B", "B", "C", "C", "D", "D", "F", "F"
    ]
    assert _health_grade(None) is None
