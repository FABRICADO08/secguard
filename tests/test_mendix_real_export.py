"""Exports in the shape `mx dump-mpr` produces for Mendix 10/11 projects."""

import json
from pathlib import Path

from backend.platforms.mendix.parser import MendixModelParser
from backend.repository.mendix import analyse_mendix


def _module(name, app_store=False):
    return {"$Type": "Projects$Module", "$ID": f"module-{name}", "name": name, "fromAppStore": app_store}


def _page(qualified_name, roles):
    return {
        "$Type": "Pages$Page",
        "$QualifiedName": qualified_name,
        "name": qualified_name.split(".")[-1],
        "allowedRoles": roles,
    }


def _session_entity():
    return {
        "$Type": "DomainModels$DomainModel",
        "entities": [{
            "$Type": "DomainModels$Entity",
            "$ID": "entity-session",
            "$QualifiedName": "System.Session",
            "name": "Session",
            "attributes": [],
            "accessRules": [{
                "$Type": "DomainModels$AccessRule",
                "$ID": "rule-session",
                "moduleRoles": ["System.User"],
                "allowCreate": False,
                "allowDelete": True,
                "defaultMemberAccessRights": "None",
                "xPathConstraint": "",
            }],
        }],
    }


EXPORT = {
    "units": [
        _module("Shop"),
        _module("System"),
        {"$Type": "Security$ModuleSecurity", "moduleRoles": [
            {"$Type": "Security$ModuleRole", "$ID": "role-user", "$QualifiedName": "Shop.User", "name": "User"},
            {"$Type": "Security$ModuleRole", "$ID": "role-system", "$QualifiedName": "System.User", "name": "User"},
        ]},
        _page("Shop.Home", ["Shop.User"]),
        _page("Shop.Orders", ["Shop.User"]),
        {
            "$Type": "Microflows$Microflow",
            "$QualifiedName": "Shop.ACT_Order",
            "name": "ACT_Order",
            "applyEntityAccess": False,
            "allowedModuleRoles": ["Shop.User"],
        },
        _session_entity(),
    ]
}


def test_pages_microflows_and_modules_of_a_real_export_are_parsed():
    model = MendixModelParser(EXPORT).parse()

    assert {page.qualified_name: page.allowed_module_roles for page in model.pages} == {
        "Shop.Home": ["Shop.User"],
        "Shop.Orders": ["Shop.User"],
    }
    assert [flow.allowed_module_roles for flow in model.microflows] == [["Shop.User"]]
    assert model.microflows[0].bypasses_entity_access
    assert {"Shop", "System"} <= {module.name for module in model.modules}


def test_platform_system_module_findings_are_left_out(tmp_path):
    (tmp_path / "App.mpr").write_bytes(b"")
    export = tmp_path / "App.mpr.json"
    export.write_text(json.dumps(EXPORT), encoding="utf-8")

    summary, findings = analyse_mendix(tmp_path, export)

    assert summary["analyzed"] is True
    assert not [item for item in findings if "System." in item["title"]]



def _additive_access_export():
    return {
        "units": [{
            "$Type": "DomainModels$Entity",
            "$ID": "entity-secret",
            "$QualifiedName": "Sales.CustomerSecret",
            "name": "CustomerSecret",
            "attributes": [{
                "$Type": "DomainModels$Attribute",
                "$ID": "secret-id",
                "$QualifiedName": "Sales.CustomerSecret.Secret",
                "name": "Secret",
                "type": {"$Type": "DomainModels$StringAttributeType"},
            }],
            "accessRules": [
                {
                    "$Type": "DomainModels$AccessRule",
                    "$ID": "rule-create",
                    "moduleRoles": ["Sales.Agent"],
                    "allowCreate": True,
                    "allowDelete": False,
                    "defaultMemberAccessRights": "Read",
                    "xPathConstraint": "",
                },
                {
                    "$Type": "DomainModels$AccessRule",
                    "$ID": "rule-delete",
                    "moduleRoles": ["Sales.Agent"],
                    "allowCreate": False,
                    "allowDelete": True,
                    "defaultMemberAccessRights": "Read",
                    "xPathConstraint": "[Status = 'Open']",
                    "memberAccesses": [{
                        "$Type": "DomainModels$MemberAccess",
                        "attribute": "secret-id",
                        "accessRights": "ReadWrite",
                    }],
                },
                {
                    "$Type": "DomainModels$AccessRule",
                    "$ID": "rule-other-role",
                    "moduleRoles": ["Sales.Auditor"],
                    "allowCreate": False,
                    "allowDelete": False,
                    "defaultMemberAccessRights": "Read",
                    "xPathConstraint": "[Status = 'Closed']",
                },
            ],
        }]
    }


def _role_access_by_identity(result):
    return {
        (item["entity"], item["module_role"]): item
        for item in result["model"]["entity_role_access"]
    }


def _assert_agent_access(agent):
    assert agent["access_rule_count"] == 2
    assert agent["entity_rights"] == {"create": True, "delete": True}
    assert agent["default_member_rights"] == ["read"]
    assert agent["member_rights"] == {"Sales.CustomerSecret.Secret": ["read", "write"]}
    assert agent["xpath_constraints"] == ["[Status = 'Open']"]
    assert agent["has_unrestricted_object_access"] is True
    assert agent["rule_ids"] == ["rule-create", "rule-delete"]


def _assert_auditor_access(auditor):
    assert auditor["access_rule_count"] == 1
    assert auditor["entity_rights"] == {"create": False, "delete": False}
    assert auditor["has_unrestricted_object_access"] is False


def test_role_access_matrix_combines_additive_rules_per_entity_and_role():
    from backend.platforms.mendix.service import analyze_model

    parsed = MendixModelParser(_additive_access_export()).parse()
    assert parsed.entities[0].access_rules[1].member_accesses
    access = _role_access_by_identity(analyze_model(_additive_access_export()))
    _assert_agent_access(access[("Sales.CustomerSecret", "Sales.Agent")])
    _assert_auditor_access(access[("Sales.CustomerSecret", "Sales.Auditor")])


def test_generalization_is_reported_without_inheriting_parent_access_rules():
    export = {
        "units": [
            {
                "$Type": "DomainModels$Entity",
                "$ID": "parent",
                "$QualifiedName": "Sales.BaseAccount",
                "name": "BaseAccount",
                "generalization": {"$Type": "DomainModels$Entity", "$QualifiedName": "System.User"},
                "attributes": [],
                "accessRules": [{
                    "$Type": "DomainModels$AccessRule",
                    "$ID": "parent-rule",
                    "moduleRoles": ["Sales.Manager"],
                    "allowCreate": False,
                    "allowDelete": False,
                    "defaultMemberAccessRights": "ReadWrite",
                    "xPathConstraint": "[Owner = '[%CurrentUser%]']",
                }],
            },
            {
                "$Type": "DomainModels$Entity",
                "$ID": "child",
                "$QualifiedName": "Sales.CustomerAccount",
                "name": "CustomerAccount",
                "generalization": {"$Type": "DomainModels$Entity", "$QualifiedName": "Sales.BaseAccount"},
                "attributes": [],
                "accessRules": [],
            },
        ]
    }

    from backend.platforms.mendix.service import analyze_model

    result = analyze_model(export)
    entities = {item["qualified_name"]: item for item in result["model"]["entities"]}
    access = result["model"]["entity_role_access"]

    assert entities["Sales.CustomerAccount"]["generalization"] == "Sales.BaseAccount"
    assert result["model"]["security_semantics"]["entity_access_rules_inherited"] is False
    assert result["model"]["security_semantics"]["system_user_specializations"] == [
        "Sales.BaseAccount", "Sales.CustomerAccount"
    ]
    assert {item["entity"] for item in access} == {"Sales.BaseAccount"}
    assert not [item for item in access if item["entity"] == "Sales.CustomerAccount"]



def _microflow_with_activities(apply_entity_access, roles, activities):
    return {
        "$Type": "Microflows$Microflow",
        "$QualifiedName": "Sales.ACT_ManageCustomer",
        "name": "ACT_ManageCustomer",
        "applyEntityAccess": apply_entity_access,
        "allowedModuleRoles": roles,
        "objectCollection": {
            "$Type": "Microflows$MicroflowObjectCollection",
            "objects": activities,
        },
    }


def _action_activity(activity_id, name, action_type, **action_fields):
    return {
        "$Type": "Microflows$ActionActivity",
        "$ID": activity_id,
        "name": name,
        "action": {"$Type": action_type, **action_fields},
    }


def _assert_mutation_bypass_finding(finding):
    assert finding["location"] == "Sales.ACT_ManageCustomer"
    assert finding["evidence"]["allowed_module_roles"] == ["Sales.Agent"]
    activity = finding["evidence"]["mutating_activities"][0]
    assert activity["operation"] == "delete_object"
    assert activity["activity_id"] == "activity-delete"


def _assert_java_action_boundary_finding(finding):
    call = finding["evidence"]["java_action_calls"][0]
    assert call["java_action"] == "Sales.HashSecret"
    assert call["activity_id"] == "activity-java"


def test_microflow_mutation_bypass_reports_activity_evidence_and_java_boundary():
    from backend.platforms.mendix.service import analyze_model

    fixture = Path(__file__).parent / "fixtures/mendix/microflow_mutation_security.json"
    export = json.loads(fixture.read_text(encoding="utf-8"))
    result = analyze_model(export)
    findings = {item["rule_id"]: item for item in result["findings"]}
    flow = result["model"]["microflows"][0]

    _assert_mutation_bypass_finding(findings["MXSEC-202"])
    _assert_java_action_boundary_finding(findings["MXSEC-203"])
    assert flow["security_sensitive_activities"][0]["operation"] == "delete_object"
    assert flow["java_action_source_analysis"] == "repository_source_scan_separate"
    assert flow["java_action_calls"][0]["java_action"] == "Sales.HashSecret"


def test_microflow_mutation_rule_does_not_flag_entity_access_enabled_or_roleless_flows():
    from backend.platforms.mendix.service import analyze_model

    safe = _microflow_with_activities(True, ["Sales.Agent"], [
        _action_activity("safe-delete", "Delete", "Microflows$DeleteAction"),
    ])
    roleless = _microflow_with_activities(False, [], [
        _action_activity("roleless-delete", "Delete", "Microflows$DeleteAction"),
    ])
    roleless["$QualifiedName"] = "Sales.ACT_ManageCustomerRoleless"
    result = analyze_model({"units": [safe, roleless]})

    assert not [item for item in result["findings"] if item["rule_id"] == "MXSEC-202"]
    assert len([item for item in result["findings"] if item["rule_id"] == "MXSEC-201"]) == 1



def test_java_action_boundary_rule_requires_disabled_entity_access_and_role_scope():
    from backend.platforms.mendix.service import analyze_model

    java_activity = _action_activity(
        "java-safe", "Call Java", "Microflows$JavaActionCallAction",
        javaAction={"$QualifiedName": "Sales.HashSecret"},
    )
    safe = _microflow_with_activities(True, ["Sales.Agent"], [java_activity])
    roleless = _microflow_with_activities(False, [], [java_activity])
    result = analyze_model({"units": [safe, roleless]})

    assert not [item for item in result["findings"] if item["rule_id"] == "MXSEC-203"]



def test_page_visibility_summary_distinguishes_restricted_from_unspecified():
    from backend.platforms.mendix.service import analyze_model

    export = {
        **EXPORT,
        "units": [*EXPORT["units"], _page("Shop.Landing", [])],
    }
    result = analyze_model(export)
    pages = {
        item["qualified_name"]: item
        for item in result["model"]["pages"]
    }

    assert pages["Shop.Home"]["visibility_scope"] == "module_role_restricted"
    assert pages["Shop.Home"]["has_explicit_module_role_allow_list"] is True
    assert pages["Shop.Landing"]["visibility_scope"] == "no_explicit_module_role_allow_list"
    assert pages["Shop.Landing"]["has_explicit_module_role_allow_list"] is False


def test_nanoflow_activity_inventory_is_reported_without_server_side_rule_claims():
    from backend.platforms.mendix.service import analyze_model

    export = {
        "units": [{
            "$Type": "Nanoflows$Nanoflow",
            "$ID": "nanoflow-update",
            "$QualifiedName": "Sales.NF_UpdateCustomer",
            "name": "NF_UpdateCustomer",
            "objectCollection": {
                "$Type": "Nanoflows$MicroflowObjectCollection",
                "objects": [{
                    "$Type": "Nanoflows$ActionActivity",
                    "$ID": "nanoflow-create",
                    "name": "Create customer",
                    "action": {
                        "$Type": "Nanoflows$CreateObjectAction",
                        "entity": {"$QualifiedName": "Sales.Customer"},
                    },
                }],
            },
        }]
    }

    result = analyze_model(export)
    nanoflow = result["model"]["nanoflows"][0]

    assert nanoflow["qualified_name"] == "Sales.NF_UpdateCustomer"
    assert nanoflow["security_sensitive_activities"][0]["operation"] == "create_object"
    assert nanoflow["security_boundary"] == "client_side_flow_not_server_entity_authorization"
    assert result["model"]["modules"][0]["name"] == "Sales"
    assert result["findings"] == []



def _mendix_fixture_paths(repository_root):
    fixture_root = repository_root / "tests/fixtures"
    paths = (*fixture_root.glob("mendix*.json"), *(fixture_root / "mendix").glob("*.json"))
    return {
        str(path.relative_to(repository_root))
        for path in paths
        if path.name != "manifest.json"
    }


def _assert_fixture_provenance(entry):
    assert entry["provenance"].strip()
    if entry["source_kind"] == "real_release_export":
        assert entry["studio_pro_version"]
        assert entry["mxbuild_version"]
        assert entry["path"].endswith(".json")
        return

    assert entry["source_kind"] == "synthetic"
    assert entry["studio_pro_version"] is None
    assert entry["mxbuild_version"] is None


def test_fixture_manifest_tracks_provenance_and_never_mislabels_synthetic_exports():
    repository_root = Path(__file__).resolve().parents[1]
    manifest_path = repository_root / "tests/fixtures/mendix/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["schema_version"] == 1
    entries = manifest["fixtures"]
    by_path = {entry["path"]: entry for entry in entries}
    expected_paths = _mendix_fixture_paths(repository_root)

    assert expected_paths <= set(by_path)
    for entry in entries:
        _assert_fixture_provenance(entry)

    assert all(by_path[path]["source_kind"] == "synthetic" for path in expected_paths)



def test_parser_inventories_every_typed_node_in_the_original_export():
    model = MendixModelParser(EXPORT).parse()

    assert model.element_type_counts["Projects$Module"] == 2
    assert model.element_type_counts["Pages$Page"] == 2
    assert model.element_type_counts["Microflows$Microflow"] == 1
    assert model.element_type_counts["DomainModels$Entity"] == 1
    assert model.element_type_counts["DomainModels$AccessRule"] == 1



def test_parser_inventories_field_names_without_copying_model_values():
    model = MendixModelParser(EXPORT).parse()

    assert "name" in model.element_type_field_inventory["Projects$Module"]
    assert "$Type" not in model.element_type_field_inventory["Projects$Module"]
    assert isinstance(model.element_type_field_inventory["Projects$Module"], list)



def test_parser_recognizes_nanoflows_in_the_microflows_namespace():
    export = {
        "units": [{
            "$Type": "Microflows$Nanoflow",
            "$QualifiedName": "Sales.CalculateTax",
            "name": "CalculateTax",
            "objectCollection": {
                "$Type": "Microflows$MicroflowObjectCollection",
                "objects": [{
                    "$Type": "Microflows$ActionActivity",
                    "action": {
                        "$Type": "Microflows$JavaScriptActionCallAction",
                        "javaScriptAction": {"$QualifiedName": "Sales.CalculateTaxClient"},
                    },
                }],
            },
        }]
    }

    model = MendixModelParser(export).parse()

    assert len(model.nanoflows) == 1
    assert model.nanoflows[0].qualified_name == "Sales.CalculateTax"
    assert len(model.nanoflows[0].activities) == 1
    assert model.element_type_counts["Microflows$Nanoflow"] == 1



def test_nanoflow_model_summary_exposes_javascript_and_nanoflow_calls():
    from backend.platforms.mendix.service import analyze_model

    export = {
        "units": [{
            "$Type": "Microflows$Nanoflow",
            "$QualifiedName": "Sales.CalculateTax",
            "name": "CalculateTax",
            "objectCollection": {
                "$Type": "Microflows$MicroflowObjectCollection",
                "objects": [
                    {
                        "$Type": "Microflows$ActionActivity",
                        "action": {
                            "$Type": "Microflows$JavaScriptActionCallAction",
                            "javaScriptAction": {"$QualifiedName": "Sales.CalculateTaxClient"},
                        },
                    },
                    {
                        "$Type": "Microflows$ActionActivity",
                        "action": {
                            "$Type": "Microflows$NanoflowCallAction",
                            "nanoflowCall": {"nanoflow": {"$QualifiedName": "Sales.ValidateTax"}},
                        },
                    },
                ],
            },
        }]
    }

    result = analyze_model(export)
    nanoflow = result["model"]["nanoflows"][0]

    assert nanoflow["javascript_action_calls"][0]["javascript_action"] == "Sales.CalculateTaxClient"
    assert nanoflow["nanoflow_calls"][0]["called_nanoflow"] == "Sales.ValidateTax"
