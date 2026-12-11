"""Evidence-based extraction of microflow action activities from dump-mpr JSON."""

from __future__ import annotations

from typing import Any


_ACTION_OPERATIONS = {
    "CreateChangeAction": "create_object",
    "CreateObjectAction": "create_object",
    "ChangeAction": "change_object",
    "ChangeObjectAction": "change_object",
    "DeleteAction": "delete_object",
    "DeleteObjectAction": "delete_object",
    "CommitAction": "commit_object",
    "CommitObjectsAction": "commit_object",
    "RetrieveAction": "retrieve_object",
    "MicroflowCallAction": "call_microflow",
    "CallMicroflowAction": "call_microflow",
    "JavaScriptActionCallAction": "call_javascript_action",
    "NanoflowCallAction": "call_nanoflow",
    "CallJavaAction": "call_java_action",
    "JavaActionCallAction": "call_java_action",
}


def _iter_activity_nodes(value: Any, depth: int = 0):
    if depth > 40:
        return
    if isinstance(value, list):
        for child in value:
            yield from _iter_activity_nodes(child, depth + 1)
        return
    if not isinstance(value, dict):
        return
    if str(value.get("$Type", "")).endswith("ActionActivity"):
        yield value
    for key in ("objectCollection", "objects", "activities"):
        child = value.get(key)
        if isinstance(child, (dict, list)):
            yield from _iter_activity_nodes(child, depth + 1)


def _reference_name(value: Any) -> str:
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return ""
    return str(
        value.get("$QualifiedName")
        or value.get("qualifiedName")
        or value.get("name")
        or value.get("$Ref")
        or ""
    )


def _action_metadata(activity: dict[str, Any]) -> dict[str, str]:
    action = activity.get("action")
    if not isinstance(action, dict):
        return {}
    action_type = str(action.get("$Type") or "")
    storage_type = action_type.rsplit("$", 1)[-1]
    operation = _ACTION_OPERATIONS.get(storage_type)
    if not operation:
        return {}
    java_action = _reference_name(
        action.get("javaAction") or action.get("javaActionRef")
    )
    microflow_call = action.get("microflowCall")
    if isinstance(microflow_call, dict):
        microflow_call = (
            microflow_call.get("microflow")
            or microflow_call.get("microflowRef")
        )
    called_microflow = _reference_name(
        microflow_call or action.get("microflow")
    )
    javascript_action = _reference_name(
        action.get("javaScriptAction") or action.get("javaScriptActionRef")
    )
    nanoflow_call = action.get("nanoflowCall") or action.get("nanoflow")
    if isinstance(nanoflow_call, dict):
        nanoflow_call = nanoflow_call.get("nanoflow") or nanoflow_call.get("nanoflowRef")
    called_nanoflow = _reference_name(nanoflow_call)
    target_entity = _reference_name(
        action.get("entity")
        or action.get("entityType")
        or action.get("targetEntity")
    )
    return {
        "action_type": action_type,
        "operation": operation,
        "java_action": java_action,
        "called_microflow": called_microflow,
        "javascript_action": javascript_action,
        "called_nanoflow": called_nanoflow,
        "target_entity": target_entity,
    }


def extract_microflow_activities(node: dict[str, Any]) -> list[dict[str, str]]:
    """Return bounded, reference-only activity metadata; never copy expressions."""
    activities = []
    seen = set()
    for activity in _iter_activity_nodes(node.get("objectCollection")):
        metadata = _action_metadata(activity)
        if not metadata:
            continue
        activity_id = str(activity.get("$ID") or "")
        name = str(activity.get("name") or "")
        identity = activity_id or (name, metadata["action_type"])
        if identity in seen:
            continue
        seen.add(identity)
        activities.append({
            "activity_id": activity_id,
            "name": name,
            **metadata,
        })
        if len(activities) >= 1000:
            break
    return activities


__all__ = ["extract_microflow_activities", "mutating_bypass_finding", "java_action_bypass_finding", "analyze_microflows"]



_MUTATING_OPERATIONS = {
    "create_object", "change_object", "delete_object", "commit_object"
}


def _flow_value(flow: Any, name: str, default: Any = None) -> Any:
    if isinstance(flow, dict):
        return flow.get(name, default)
    return getattr(flow, name, default)


def _flow_roles(flow: Any) -> list[str]:
    roles = _flow_value(flow, "allowed_module_roles", []) or []
    if isinstance(roles, str):
        return [roles] if roles.strip() else []
    return [str(role) for role in roles if str(role).strip()]


def _mutating_activities(flow: Any) -> list[dict[str, Any]]:
    activities = _flow_value(flow, "activities", []) or []
    return [
        activity for activity in activities
        if _flow_value(activity, "operation", "") in _MUTATING_OPERATIONS
    ]


def _activity_evidence(activities: list[dict[str, Any]]) -> list[dict[str, str]]:
    fields = ("activity_id", "name", "operation", "action_type", "target_entity")
    return [
        {key: str(_flow_value(activity, key, "") or "") for key in fields}
        for activity in activities
    ]


def _flow_name(flow: Any) -> str:
    return str(
        _flow_value(flow, "qualified_name")
        or _flow_value(flow, "name")
        or ""
    )


def _flow_module(flow: Any, name: str) -> str:
    return str(_flow_value(flow, "module") or name.split(".", 1)[0])


def _flow_bypasses_entity_access(flow: Any) -> bool:
    return _flow_value(flow, "apply_entity_access", True) is False


def _java_action_calls(flow: Any) -> list[Any]:
    activities = _flow_value(flow, "activities", []) or []
    return [
        activity for activity in activities
        if _flow_value(activity, "operation", "") == "call_java_action"
        and _flow_value(activity, "java_action", "")
    ]


def _unrestricted_microflow_finding(flow: Any) -> dict[str, Any] | None:
    if not _flow_bypasses_entity_access(flow) or _flow_roles(flow):
        return None
    name = _flow_name(flow)
    if not name:
        return None
    return {
        "rule_id": "MXSEC-201",
        "severity": "high",
        "title": "Microflow bypasses entity access without a role restriction",
        "microflow": name,
        "module": _flow_module(flow, name),
        "roles": [],
        "evidence": {
            "apply_entity_access": False,
            "allowed_module_roles": [],
            "access_scope": "unrestricted_by_module_role_allow_list",
        },
        "recommendation": (
            "Enable entity access where possible. If bypass is required, "
            "restrict the microflow to the minimum module roles and enforce "
            "authorization and object-level checks inside the flow."
        ),
    }


def _mutating_bypass_payload(
    flow: Any, roles: list[str], activities: list[dict[str, Any]], name: str
) -> dict[str, Any]:
    return {
        "rule_id": "MXSEC-202",
        "severity": "high",
        "title": "Role-restricted microflow bypasses entity access for data mutation",
        "microflow": name,
        "module": _flow_module(flow, name),
        "roles": roles,
        "evidence": {
            "apply_entity_access": False,
            "allowed_module_roles": roles,
            "mutating_activities": _activity_evidence(activities),
            "java_action_calls": [
                str(_flow_value(item, "java_action", "") or "")
                for item in _java_action_calls(flow)
            ],
            "object_level_authorization_verified": False,
        },
        "recommendation": (
            "Enable entity access where possible. If the flow must bypass it, "
            "enforce and test object-level authorization before every create, "
            "change, delete or commit operation. Review called Java actions "
            "separately because their source is not available in this model export."
        ),
    }


def mutating_bypass_finding(flow: Any) -> dict[str, Any] | None:
    """Flag role-restricted server flows that bypass entity access for mutations."""
    if not _flow_bypasses_entity_access(flow):
        return None
    roles = _flow_roles(flow)
    activities = _mutating_activities(flow)
    name = _flow_name(flow)
    if not roles or not activities or not name:
        return None
    return _mutating_bypass_payload(flow, roles, activities, name)


def _java_action_bypass_payload(
    flow: Any, roles: list[str], calls: list[Any], name: str
) -> dict[str, Any]:
    java_actions = sorted({
        str(_flow_value(activity, "java_action"))
        for activity in calls
    })
    return {
        "rule_id": "MXSEC-203",
        "severity": "medium",
        "title": "Java action is called from a microflow that bypasses entity access",
        "microflow": name,
        "module": _flow_module(flow, name),
        "roles": roles,
        "java_actions": java_actions,
        "evidence": {
            "apply_entity_access": False,
            "allowed_module_roles": roles,
            "java_action_calls": [
                {
                    "activity_id": str(_flow_value(activity, "activity_id", "") or ""),
                    "activity_name": str(_flow_value(activity, "name", "") or ""),
                    "java_action": str(_flow_value(activity, "java_action") or ""),
                }
                for activity in calls
            ],
            "java_action_source_analysis": "not_available_from_dump_mpr",
        },
        "recommendation": (
            "Review each referenced Java action's source for direct database access, "
            "authorization checks and object-level ownership validation. The model "
            "export identifies the call site but cannot prove whether the Java "
            "implementation enforces authorization."
        ),
    }


def java_action_bypass_finding(flow: Any) -> dict[str, Any] | None:
    """Surface Java action calls whose caller has disabled entity access."""
    if not _flow_bypasses_entity_access(flow):
        return None
    roles = _flow_roles(flow)
    calls = _java_action_calls(flow)
    name = _flow_name(flow)
    if not roles or not calls or not name:
        return None
    return _java_action_bypass_payload(flow, roles, calls, name)


def analyze_microflows(microflows: list[Any]) -> list[dict[str, Any]]:
    """Run the microflow-specific checks without coupling them to the main analyzer."""
    findings = []
    finders = (
        _unrestricted_microflow_finding,
        mutating_bypass_finding,
        java_action_bypass_finding,
    )
    for flow in microflows:
        for finder in finders:
            finding = finder(flow)
            if finding is not None:
                findings.append(finding)
    return findings


__all__ = [
    "extract_microflow_activities",
    "mutating_bypass_finding",
    "java_action_bypass_finding",
]
