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
