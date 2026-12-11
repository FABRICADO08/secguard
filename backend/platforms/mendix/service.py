from __future__ import annotations

from typing import Any

from backend.platforms.errors import EmptyModelError
from backend.platforms.mendix.analyzer import MendixSecurityAnalyzer
from backend.platforms.mendix.findings import to_findings
from backend.platforms.mendix.model import MendixModel
from backend.platforms.mendix.parser import MendixModelParser

EMPTY_MODEL = (
    "No Mendix model elements were found. Upload a dump-mpr "
    "JSON export containing modules, entities, microflows, "
    "pages or security roles."
)


def _field(element: Any, name: str, default: Any) -> Any:
    """
    Read a model element field.

    MendixModelParser falls back to ``cls.__new__`` when a model class
    does not accept every parsed keyword, so elements can legitimately
    miss dataclass fields that would otherwise always be present.
    """

    value = getattr(element, name, default)

    return default if value is None else value


def _identity(elements: list[Any]) -> list[dict[str, str]]:
    return [
        {
            "name": _field(element, "name", ""),
            "qualified_name": _field(element, "qualified_name", ""),
            "module": _field(element, "module", ""),
        }
        for element in elements
    ]


def _model_modules(model: MendixModel) -> list[dict[str, Any]]:
    return [
        {
            "name": _field(module, "name", ""),
            "qualified_name": _field(module, "qualified_name", ""),
            "entity_count": len(_field(module, "entities", [])),
        }
        for module in model.modules
    ]


def _model_entities(model: MendixModel) -> list[dict[str, Any]]:
    return [
        {
            "name": _field(entity, "name", ""),
            "qualified_name": _field(entity, "qualified_name", ""),
            "module": _field(entity, "module", ""),
            "generalization": _field(entity, "generalization", ""),
            "attribute_count": len(_field(entity, "attributes", [])),
            "access_rule_count": len(_field(entity, "access_rules", [])),
        }
        for entity in model.entities
    ]


def _model_associations(model: MendixModel) -> list[dict[str, Any]]:
    return [
        {
            "name": _field(item, "name", ""),
            "qualified_name": _field(item, "qualified_name", ""),
            "parent": _field(item, "parent", ""),
            "child": _field(item, "child", ""),
            "parent_delete_behavior": _field(item, "parent_delete_behavior", ""),
            "child_delete_behavior": _field(item, "child_delete_behavior", ""),
        }
        for item in model.associations
    ]


def _microflow_activity_groups(activities: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "activities": activities,
        "security_sensitive_activities": [
            activity for activity in activities
            if activity.get("operation") in {
                "create_object", "change_object", "delete_object", "commit_object"
            }
        ],
        "java_action_calls": [
            activity for activity in activities
            if activity.get("operation") == "call_java_action"
        ],
        "javascript_action_calls": [
            activity for activity in activities
            if activity.get("operation") == "call_javascript_action"
        ],
        "nanoflow_calls": [
            activity for activity in activities
            if activity.get("operation") == "call_nanoflow"
        ],
        "java_action_source_analysis": "repository_source_scan_separate",
        "javascript_action_source_analysis": "repository_source_scan_separate",
    }


def _model_flow(item: Any) -> dict[str, Any]:
    activities = list(_field(item, "activities", []) or [])
    return {
        "name": _field(item, "name", ""),
        "qualified_name": _field(item, "qualified_name", ""),
        "module": _field(item, "module", ""),
        "apply_entity_access": bool(_field(item, "apply_entity_access", True)),
        "allowed_module_roles": list(_field(item, "allowed_module_roles", [])),
        **_microflow_activity_groups(activities),
    }


def _model_flows(model: MendixModel) -> list[dict[str, Any]]:
    return [_model_flow(item) for item in model.microflows]


def _page_visibility_summary(roles: list[str]) -> dict[str, Any]:
    return {
        "has_explicit_module_role_allow_list": bool(roles),
        "visibility_scope": (
            "module_role_restricted"
            if roles else "no_explicit_module_role_allow_list"
        ),
    }


def _model_page(item: Any) -> dict[str, Any]:
    roles = list(
        _field(item, "allowed_module_roles", [])
        or _field(item, "allowed_roles", [])
    )
    return {
        "name": _field(item, "name", ""),
        "qualified_name": _field(item, "qualified_name", ""),
        "module": _field(item, "module", ""),
        "allowed_module_roles": roles,
        **_page_visibility_summary(roles),
    }


def _model_pages(model: MendixModel) -> list[dict[str, Any]]:
    return [_model_page(item) for item in model.pages]


def _model_nanoflow(item: Any) -> dict[str, Any]:
    activities = list(_field(item, "activities", []) or [])
    return {
        "name": _field(item, "name", ""),
        "qualified_name": _field(item, "qualified_name", ""),
        "module": _field(item, "module", ""),
        **_microflow_activity_groups(activities),
        "security_boundary": "client_side_flow_not_server_entity_authorization",
    }


def _model_nanoflows(model: MendixModel) -> list[dict[str, Any]]:
    return [_model_nanoflow(item) for item in model.nanoflows]


def _model_access_rules(model: MendixModel) -> list[dict[str, Any]]:
    return [
        {
            "entity": _field(item, "entity", ""),
            "roles": list(_field(item, "roles", [])),
            "allow_create": bool(_field(item, "allow_create", False)),
            "allow_delete": bool(_field(item, "allow_delete", False)),
            "default_member_access_rights": _field(
                item, "default_member_access_rights", ""
            ),
            "xpath_constraint": _field(item, "xpath_constraint", ""),
        }
        for item in model.access_rules
    ]



def _permission_names(value: Any) -> set[str]:
    compact = str(value or "").strip().lower().replace(" ", "").replace(",", "")
    if compact in {"readwrite", "full"}:
        return {"read", "write"}
    if compact in {"read", "readonly"}:
        return {"read"}
    if compact == "write":
        return {"write"}
    return set()


def _new_role_access(entity: str, role: str) -> dict[str, Any]:
    return {
        "entity": entity,
        "module_role": role,
        "rule_ids": [],
        "access_rule_count": 0,
        "entity_rights": {"create": False, "delete": False},
        "default_member_rights": set(),
        "member_rights": {},
        "xpath_constraints": set(),
        "unrestricted_object_rule_count": 0,
    }


def _merge_entity_rights(record: dict[str, Any], rule: Any) -> None:
    rights = record["entity_rights"]
    rights["create"] |= bool(_field(rule, "allow_create", False))
    rights["delete"] |= bool(_field(rule, "allow_delete", False))


def _merge_member_rights(record: dict[str, Any], rule: Any) -> bool:
    has_rights = False
    for member in _field(rule, "member_accesses", []) or []:
        name = str(member.get("attribute") or member.get("association") or "")
        rights = _permission_names(member.get("access_rights"))
        has_rights |= bool(rights)
        if name and rights:
            record["member_rights"].setdefault(name, set()).update(rights)
    return has_rights


def _merge_role_access(record: dict[str, Any], rule: Any) -> None:
    record["access_rule_count"] += 1
    rule_id = str(_field(rule, "id", "") or "")
    if rule_id:
        record["rule_ids"].append(rule_id)
    _merge_entity_rights(record, rule)
    default_rights = _permission_names(
        _field(rule, "default_member_access_rights", "")
    )
    record["default_member_rights"].update(default_rights)
    xpath = str(_field(rule, "xpath_constraint", "") or "").strip()
    if xpath:
        record["xpath_constraints"].add(xpath)
    member_access = _merge_member_rights(record, rule)
    object_access = (
        bool(_field(rule, "allow_delete", False))
        or bool(default_rights)
        or member_access
    )
    if object_access and not xpath:
        record["unrestricted_object_rule_count"] += 1


def _add_entity_role_rule(
    records: dict[tuple[str, str], dict[str, Any]],
    entity_name: str,
    rule: Any,
    role: Any,
) -> None:
    role_name = str(role or "")
    if not entity_name or not role_name:
        return
    key = (entity_name, role_name)
    record = records.setdefault(key, _new_role_access(entity_name, role_name))
    _merge_role_access(record, rule)


def _serialize_role_access(
    records: dict[tuple[str, str], dict[str, Any]]
) -> list[dict[str, Any]]:
    return [
        {
            **record,
            "rule_ids": sorted(record["rule_ids"]),
            "default_member_rights": sorted(record["default_member_rights"]),
            "member_rights": {
                name: sorted(rights)
                for name, rights in sorted(record["member_rights"].items())
            },
            "xpath_constraints": sorted(record["xpath_constraints"]),
            "has_unrestricted_object_access": (
                record["unrestricted_object_rule_count"] > 0
            ),
        }
        for _key, record in sorted(records.items())
    ]


def _model_entity_role_access(model: MendixModel) -> list[dict[str, Any]]:
    records: dict[tuple[str, str], dict[str, Any]] = {}
    for entity in model.entities:
        entity_name = str(_field(entity, "qualified_name", "") or "")
        for rule in _field(entity, "access_rules", []) or []:
            for role in _field(rule, "roles", []) or []:
                _add_entity_role_rule(records, entity_name, rule, role)
    return _serialize_role_access(records)


def _has_system_user_generalization(
    entity: Any, entities: dict[str, Any]
) -> bool:
    parent = str(_field(entity, "generalization", "") or "")
    visited = set()
    while parent:
        if parent == "System.User":
            return True
        if parent in visited:
            return False
        visited.add(parent)
        parent_entity = entities.get(parent)
        if parent_entity is None:
            return False
        parent = str(_field(parent_entity, "generalization", "") or "")
    return False


def _system_user_specializations(model: MendixModel) -> list[str]:
    entities = {
        str(_field(entity, "qualified_name", "") or ""): entity
        for entity in model.entities
        if _field(entity, "qualified_name", "")
    }
    return sorted(
        str(_field(entity, "qualified_name", "") or "")
        for entity in model.entities
        if _has_system_user_generalization(entity, entities)
    )


def _model_element_total(counts: dict[str, int], prefixes: tuple[str, ...]) -> int:
    return sum(
        count for node_type, count in counts.items()
        if any(node_type.startswith(prefix) for prefix in prefixes)
    )


def _coverage_area(
    counts: dict[str, int], prefixes: tuple[str, ...], status: str, limitation: str
) -> dict[str, Any]:
    count = _model_element_total(counts, prefixes)
    return {
        "status": status if count else "not_present",
        "elements": count,
        "limitations": [limitation] if count and limitation else [],
    }


def _domain_model_coverage(counts: dict[str, int]) -> dict[str, Any]:
    total = _model_element_total(counts, ("DomainModels$",))
    gaps = _model_element_total(counts, (
        "DomainModels$ValidationRule", "DomainModels$Index",
        "DomainModels$IndexedAttribute", "Enumerations$",
    ))
    return {
        "status": "partial" if gaps else ("analysed" if total else "not_present"),
        "elements": _model_element_total(counts, ("DomainModels$", "Enumerations$")),
        "limitations": (
            ["Validation rules, indexes and enumeration semantics are inventoried but not fully normalized."]
            if gaps else []
        ),
    }


def _microflow_coverage(counts: dict[str, int]) -> dict[str, Any]:
    supported = {
        "Microflows$CreateChangeAction", "Microflows$CreateObjectAction",
        "Microflows$ChangeAction", "Microflows$ChangeObjectAction",
        "Microflows$DeleteAction", "Microflows$DeleteObjectAction",
        "Microflows$CommitAction", "Microflows$CommitObjectsAction",
        "Microflows$RetrieveAction", "Microflows$MicroflowCallAction",
        "Microflows$CallMicroflowAction", "Microflows$JavaScriptActionCallAction",
        "Microflows$CallJavaAction", "Microflows$JavaActionCallAction",
    }
    unknown = sorted(
        name for name, count in counts.items()
        if count and name.startswith("Microflows$")
        and name.endswith(("Action", "Export", "Import")) and name not in supported
    )
    present = _model_element_total(counts, ("Microflows$",))
    return {
        "status": "partial" if unknown else ("analysed" if present else "not_present"),
        "elements": counts.get("Microflows$Microflow", 0),
        "unparsed_action_types": unknown,
        "limitations": (
            ["Some microflow activity types are inventoried but not yet mapped to normalized operations."]
            if unknown else []
        ),
    }


def _page_coverage(counts: dict[str, int]) -> dict[str, Any]:
    total = _model_element_total(counts, ("Pages$",))
    gaps = total - counts.get("Pages$Page", 0)
    return {
        "status": "partial" if gaps else ("analysed" if total else "not_present"),
        "elements": total,
        "limitations": (
            ["Page widget trees, client actions, conditional visibility and widget data sources are inventoried but not fully security-analysed."]
            if gaps else []
        ),
    }


def _model_area_coverage(element_type_counts: dict[str, int]) -> dict[str, dict[str, Any]]:
    """Expose which Mendix model areas are analysed versus only inventoried."""
    counts = element_type_counts
    return {
        "domain_model": _domain_model_coverage(counts),
        "microflows": _microflow_coverage(counts),
        "pages_and_client_actions": _page_coverage(counts),
        "nanoflows": _coverage_area(
            counts, ("Nanoflows$", "Microflows$Nanoflow"), "partial",
            "Nanoflow action inventory is not yet a complete client-side security analysis.",
        ),
        "java_actions": _coverage_area(
            counts, ("JavaActions$",), "inventory_only",
            "Java-action definitions are inventoried; source-level implementation review is performed separately by repository code scanning.",
        ),
        "javascript_actions": _coverage_area(
            counts, ("JavaScriptActions$",), "inventory_only",
            "JavaScript-action model metadata is inventoried; source-level implementation review is performed separately by repository code scanning.",
        ),
        "custom_widgets": _coverage_area(
            counts, ("CustomWidgets$",), "inventory_only",
            "Custom-widget model properties and runtime behaviour are inventoried but not semantically analysed; packaged source files are scanned separately from MPK archives.",
        ),
        "published_services": _coverage_area(
            counts, ("ODataPublish$", "WebServices$"), "inventory_only",
            "Published OData and SOAP service exposure, operations and role policies are inventoried but not security-analysed.",
        ),
        "import_export_mappings": _coverage_area(
            counts, ("ImportMappings$", "ExportMappings$"), "inventory_only",
            "Import/export mapping semantics and data exposure are inventoried but not security-analysed.",
        ),
        "security_configuration": _coverage_area(
            counts, ("Security$ProjectSecurity", "Security$UserRole", "Security$PasswordPolicy", "Security$FileDocumentAccessRule", "Security$ImageAccessRule"),
            "inventory_only",
            "Project security, user-role assignment, password policy and file/image access settings are inventoried but not fully resolved.",
        ),
        "constants": _coverage_area(
            counts, ("Constants$",), "inventory_only",
            "Constant values and secret-like configuration are inventoried but not analysed.",
        ),
        "project_settings": _coverage_area(
            counts, ("Settings$",), "inventory_only",
            "Runtime, certificate, integration and deployment settings are inventoried but not security-analysed.",
        ),
        "navigation": _coverage_area(
            counts, ("Navigation$", "Menus$"), "inventory_only",
            "Navigation profiles, menus and entry visibility are inventoried but not security-analysed.",
        ),
    }


def model_summary(model: MendixModel) -> dict[str, Any]:
    """
    JSON-safe projection of the parsed model.

    The parsed model holds nested dataclasses that are neither
    serializable nor useful to a reviewer, so only the identity of each
    element and the security-relevant flags are kept.
    """

    return {
        "modules": _model_modules(model),
        "entities": _model_entities(model),
        "attributes": _identity(model.attributes),
        "associations": _model_associations(model),
        "microflows": _model_flows(model),
        "nanoflows": _model_nanoflows(model),
        "pages": _model_pages(model),
        "roles": [],
        "module_roles": _identity(model.module_roles),
        "access_rules": _model_access_rules(model),
        "element_type_inventory": dict(sorted(model.element_type_counts.items())),
        "element_type_field_inventory": {
            key: list(value)
            for key, value in sorted(model.element_type_field_inventory.items())
        },
        "model_area_coverage": _model_area_coverage(model.element_type_counts),
        "entity_role_access": _model_entity_role_access(model),
        "security_semantics": {
            "entity_access_rules_inherited": False,
            "system_user_specializations": _system_user_specializations(model),
        },
        "apis": [],
    }


def analyze_model(data: dict[str, Any]) -> dict[str, Any]:
    """
    Parse a Mendix dump-mpr JSON document and analyze its security.

    Returns the JSON-safe model projection plus normalized findings.
    """

    if not isinstance(data, dict):
        raise ValueError("Mendix model JSON root must be an object.")

    model = MendixModelParser(data).parse()

    if not any(
        (
            model.modules,
            model.entities,
            model.microflows,
            model.nanoflows,
            model.pages,
            model.module_roles,
            model.associations,
        )
    ):
        raise EmptyModelError(EMPTY_MODEL)

    findings = to_findings(
        MendixSecurityAnalyzer(model).analyze()
    )

    return {
        "model": model_summary(model),
        "findings": findings,
    }


__all__ = [
    "analyze_model",
    "model_summary",
]
