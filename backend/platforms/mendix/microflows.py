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


__all__ = ["extract_microflow_activities", "mutating_bypass_finding", "java_action_bypass_finding"]
