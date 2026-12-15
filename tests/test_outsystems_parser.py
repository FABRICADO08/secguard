import json
from pathlib import Path

import pytest

from backend.platforms.outsystems.analyzer import (
    OutSystemsSecurityAnalyzer,
)
from backend.platforms.outsystems.parser import OutSystemsModelParser


def parse(document):
    return OutSystemsModelParser(document).parse()


def test_pascal_case_keys_are_accepted():
    model = parse(
        {
            "Name": "Portal",
            "Modules": [
                {
                    "Name": "Core",
                    "Entities": [
                        {
                            "Name": "Customer",
                            "IsPublic": True,
                            "Attributes": [
                                {"Name": "Email", "DataType": "Email"}
                            ],
                        }
                    ],
                    "Screens": [{"Name": "Home", "Roles": ["User"]}],
                }
            ],
        }
    )

    assert model.name == "Portal"
    assert model.entities[0].qualified_name == "Core.Customer"
    assert model.entities[0].is_public is True
    assert model.screens[0].roles == ["User"]
    assert model.entities[0].attributes[0].entity == "Customer"


def test_roles_may_be_objects_or_strings():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "roles": [{"name": "Agent"}, "Customer"],
                    "screens": [{"name": "Home", "roles": [{"name": "Agent"}]}],
                }
            ]
        }
    )

    assert model.roles == ["Agent", "Customer"]
    assert model.screens[0].roles == ["Agent"]


def test_method_inherits_api_authentication_and_roles():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "exposedRestApis": [
                        {
                            "name": "Api",
                            "authentication": "Basic",
                            "roles": ["Agent"],
                            "methods": [
                                {"name": "List", "httpMethod": "GET"},
                                {
                                    "name": "Open",
                                    "authentication": "None",
                                    "roles": [],
                                },
                            ],
                        }
                    ],
                }
            ]
        }
    )

    inherited, overridden = model.rest_methods

    assert inherited.authentication == "Basic"
    assert inherited.roles == ["Agent"]
    assert overridden.authentication == "None"
    assert overridden.roles == ["Agent"]


def test_string_booleans_are_understood():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "entities": [
                        {
                            "name": "Customer",
                            "public": "true",
                            "exposeReadOnly": "false",
                        }
                    ],
                }
            ]
        }
    )

    assert model.entities[0].is_public is True
    assert model.entities[0].expose_read_only is False


def test_unknown_document_parses_to_an_empty_model():
    assert parse({"hello": "world"}).is_empty


def test_encrypted_and_non_sensitive_attributes_are_not_reported():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "entities": [
                        {
                            "name": "Customer",
                            "attributes": [
                                {"name": "Password", "isEncrypted": True},
                                {"name": "DisplayOrder"},
                            ],
                        }
                    ],
                }
            ]
        }
    )

    assert OutSystemsSecurityAnalyzer(model).analyze() == []


def test_anonymous_screen_with_roles_is_still_reported():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "screens": [
                        {"name": "Home", "anonymous": True, "roles": ["User"]}
                    ],
                }
            ]
        }
    )

    findings = OutSystemsSecurityAnalyzer(model).analyze()

    assert [finding["rule_id"] for finding in findings] == ["OSSEC-101"]


def test_site_property_without_a_default_value_is_not_reported():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "siteProperties": [
                        {"name": "ApiKey", "defaultValue": ""},
                        {"name": "PageSize", "defaultValue": "25"},
                    ],
                }
            ]
        }
    )

    assert OutSystemsSecurityAnalyzer(model).analyze() == []


def test_aggregate_query_with_inline_parameters_is_not_reported():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "queries": [
                        {
                            "name": "GetCustomers",
                            "kind": "Aggregate",
                            "expandInline": ["OrderBy"],
                        }
                    ],
                }
            ]
        }
    )

    assert OutSystemsSecurityAnalyzer(model).analyze() == []


def test_advanced_query_with_inline_parameters_is_reported():
    model = parse(
        {
            "modules": [
                {
                    "name": "Core",
                    "queries": [
                        {
                            "name": "SearchCustomers",
                            "kind": "Advanced SQL",
                            "expandInline": ["OrderBy"],
                        }
                    ],
                }
            ]
        }
    )

    findings = OutSystemsSecurityAnalyzer(model).analyze()

    assert [finding["rule_id"] for finding in findings] == ["OSSEC-106"]


def test_single_word_pascal_case_flags_are_honoured():
    model = parse(
        {
            "Modules": [
                {
                    "Name": "Core",
                    "Entities": [{"Name": "Customer", "Public": True}],
                    "Screens": [{"Name": "Login", "Anonymous": True}],
                }
            ]
        }
    )

    assert model.entities[0].is_public is True
    assert model.screens[0].is_anonymous is True

    findings = OutSystemsSecurityAnalyzer(model).analyze()

    assert {finding["rule_id"] for finding in findings} == {
        "OSSEC-101",
        "OSSEC-103",
    }



def test_unsupported_export_format_version_is_rejected():
    import pytest

    from backend.platforms.errors import UnsupportedModelVersionError

    with pytest.raises(UnsupportedModelVersionError, match="Supported format versions"):
        OutSystemsModelParser({"formatVersion": "2"})._export_version()


def test_partial_module_exports_are_diagnosed():
    parser = OutSystemsModelParser({"modules": []})
    module = parser._module({"name": "Core"})
    warnings = parser._module_diagnostics({"name": "Core"}, module, 0)

    assert "module_Core_has_no_recognized_security_collections" in warnings
    assert "module_Core_collection_entities_not_provided" in warnings
    assert module.coverage_status == "partial"
    assert module.collection_coverage["entities"]["status"] == "not_provided"


def test_complete_module_reports_construct_and_collection_coverage():
    model = parse({
        "modules": [{
            "name": "Core",
            "roles": [],
            "entities": [],
            "screens": [],
            "exposedRestApis": [],
            "exposedSoapApis": [],
            "consumedRestApis": [],
            "consumedSoapApis": [],
            "siteProperties": [],
            "queries": [],
        }]
    })

    module = model.modules[0]
    assert module.coverage_status == "complete"
    assert module.coverage_limitations == []
    assert module.construct_counts == {
        "entities": 0,
        "attributes": 0,
        "screens": 0,
        "rest_methods": 0,
        "soap_methods": 0,
        "consumed_apis": 0,
        "site_properties": 0,
        "queries": 0,
        "roles": 0,
    }
    assert model.export_diagnostics == []


def test_non_object_collection_entries_are_counted_as_partial_coverage():
    model = parse({
        "modules": [{
            "name": "Core",
            "roles": [],
            "entities": [{"name": "Customer"}, "invalid"],
            "screens": [],
            "exposedRestApis": [],
            "exposedSoapApis": [],
            "consumedRestApis": [],
            "consumedSoapApis": [],
            "siteProperties": [],
            "queries": [],
        }]
    })

    coverage = model.modules[0].collection_coverage["entities"]
    assert model.modules[0].coverage_status == "partial"
    assert coverage["status"] == "partial"
    assert coverage["items"] == 1
    assert coverage["invalid_entries"] == 1



@pytest.mark.parametrize(
    ("fixture_name", "expected_version"),
    [
        ("outsystems_model_v1.json", "1"),
        ("outsystems_model_v1_0.json", "1.0"),
    ],
)
def test_versioned_json_export_fixtures_are_recognized(fixture_name, expected_version):
    fixture = Path(__file__).parent / "fixtures" / fixture_name
    model = parse(json.loads(fixture.read_text(encoding="utf-8")))

    assert model.export_version == expected_version
    assert model.modules
    assert model.export_diagnostics == []
    assert model.modules[0].coverage_status == "complete"
    assert model.modules[0].collection_coverage["roles"]["status"] == "complete"


def test_scalar_roles_and_inline_parameters_are_preserved():
    model = parse({
        "modules": [{
            "name": "Core",
            "roles": "Agent",
            "screens": [{"name": "Dashboard", "roles": "Agent"}],
            "queries": [
                {
                    "name": "Search",
                    "kind": "Advanced SQL",
                    "expandInline": "OrderBy",
                },
                {
                    "name": "Filter",
                    "kind": "Advanced SQL",
                    "expandInline": {"SortColumn": True, "SafeValue": False},
                },
            ],
        }]
    })

    assert model.roles == ["Agent"]
    assert model.modules[0].collection_coverage["roles"]["status"] == "complete"
    assert model.screens[0].roles == ["Agent"]
    assert model.queries[0].inline_parameters == ["OrderBy"]
    assert model.queries[1].inline_parameters == ["SortColumn"]


def test_consumed_soap_services_are_parsed_with_protocol():
    model = parse({
        "modules": [{
            "name": "Core",
            "consumedSoapWebServices": [
                {"name": "LegacyBilling", "url": "http://soap.internal/service"}
            ],
        }]
    })

    assert len(model.consumed_apis) == 1
    assert model.consumed_apis[0].protocol == "SOAP"
    assert model.consumed_apis[0].base_url == "http://soap.internal/service"
    assert model.modules[0].coverage_status == "partial"
    assert "module_Core_collection_entities_not_provided" in model.export_diagnostics


def test_inline_parameter_mapping_and_named_object_forms_are_supported():
    model = parse({
        "modules": [{
            "name": "Core",
            "queries": [
                {
                    "name": "Mapped",
                    "kind": "Advanced SQL",
                    "expandInline": {"SortColumn": True, "FilterValue": False},
                },
                {
                    "name": "Named",
                    "kind": "Advanced SQL",
                    "expandInline": {"name": "OrderBy"},
                },
            ],
        }]
    })

    assert model.queries[0].inline_parameters == ["SortColumn"]
    assert model.queries[1].inline_parameters == ["OrderBy"]



def test_malformed_module_entries_are_reported_instead_of_silently_ignored():
    model = parse({
        "modules": [
            {"name": "Core", "entities": [{"name": "Customer"}]},
            "not-a-module",
            None,
        ]
    })

    assert model.entities[0].qualified_name == "Core.Customer"
    assert "module_at_index_1_is_not_an_object" in model.export_diagnostics
    assert "module_at_index_2_is_not_an_object" in model.export_diagnostics
    assert "module_Core_collection_screens_not_provided" in model.export_diagnostics
    assert model.modules[0].coverage_status == "partial"


def test_malformed_security_collections_are_reported():
    model = parse({
        "modules": [{
            "name": "Core",
            "entities": "not-a-collection",
            "screens": [{"name": "Home"}, "not-a-screen"],
        }]
    })

    assert "module_Core_collection_entities_is_malformed" in model.export_diagnostics
    assert (
        "module_Core_collection_screens_contains_non_object_entries"
        in model.export_diagnostics
    )



def test_malformed_top_level_module_collection_is_diagnosed():
    model = parse({"modules": "not-a-list-or-map"})

    assert model.export_diagnostics == ["modules_collection_malformed"]
