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


def test_microflow_mutation_bypass_reports_activity_evidence_and_java_boundary():
    from backend.platforms.mendix.service import analyze_model

    fixture = Path(__file__).parent / "fixtures/mendix/microflow_mutation_security.json"
    export = json.loads(fixture.read_text(encoding="utf-8"))
    result = analyze_model(export)
    finding = next(item for item in result["findings"] if item["rule_id"] == "MXSEC-202")
    flow = result["model"]["microflows"][0]

    assert finding["location"] == "Sales.ACT_ManageCustomer"
    assert finding["evidence"]["allowed_module_roles"] == ["Sales.Agent"]
    assert finding["evidence"]["mutating_activities"][0]["operation"] == "delete_object"
    assert finding["evidence"]["mutating_activities"][0]["activity_id"] == "activity-delete"
    assert finding["evidence"]["java_action_calls"] == ["Sales.HashSecret"]
    assert flow["security_sensitive_activities"][0]["operation"] == "delete_object"
    assert flow["java_action_source_analysis"] == "not_available_from_dump_mpr"
    assert flow["java_action_calls"][0]["java_action"] == "Sales.HashSecret"
    java_finding = next(item for item in result["findings"] if item["rule_id"] == "MXSEC-203")
    assert java_finding["location"] == "Sales.ACT_ManageCustomer"
    assert java_finding["evidence"]["java_action_calls"][0]["java_action"] == "Sales.HashSecret"
    assert java_finding["evidence"]["java_action_calls"][0]["activity_id"] == "activity-java"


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
