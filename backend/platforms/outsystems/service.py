from __future__ import annotations

from typing import Any

from backend.platforms.errors import EmptyModelError
from backend.platforms.outsystems.analyzer import OutSystemsSecurityAnalyzer
from backend.platforms.outsystems.findings import to_findings
from backend.platforms.outsystems.model import OutSystemsModel
from backend.platforms.outsystems.parser import OutSystemsModelParser
from backend.platforms.outsystems.urls import redact_endpoint

EMPTY_MODEL = (
    "No OutSystems model elements were found. Upload a supported JSON export "
    "containing modules with entities, screens, exposed REST/SOAP APIs, "
    "site properties or queries."
)
MALFORMED_MODULE_COLLECTION = (
    "OutSystems export is malformed: modules_collection_malformed. "
    "The modules collection must be a JSON array or object."
)


class MalformedOutSystemsExportError(EmptyModelError):
    """The top-level OutSystems module collection has an invalid shape."""


def _modules_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": module.name,
            "kind": module.kind,
            "entity_count": len(module.entities),
            "screen_count": len(module.screens),
            "rest_method_count": sum(
                method.protocol == "REST" for method in module.rest_methods
            ),
            "soap_method_count": sum(
                method.protocol == "SOAP" for method in module.rest_methods
            ),
            "role_count": len(module.roles),
            "coverage_status": module.coverage_status,
            "coverage_limitations": list(module.coverage_limitations),
            "collection_coverage": module.collection_coverage,
            "construct_counts": module.construct_counts,
        }
        for module in model.modules
    ]


def _entities_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": entity.name,
            "qualified_name": entity.qualified_name,
            "module": entity.module,
            "public": entity.is_public,
            "expose_read_only": entity.expose_read_only,
            "access_rules": [
                {
                    "role": rule.role,
                    "read": rule.can_read,
                    "create": rule.can_create,
                    "update": rule.can_update,
                    "delete": rule.can_delete,
                }
                for rule in entity.access_rules
            ],
            "attribute_count": len(entity.attributes),
        }
        for entity in model.entities
    ]


def _screens_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": screen.name,
            "qualified_name": screen.qualified_name,
            "module": screen.module,
            "anonymous": screen.is_anonymous,
            "roles": screen.roles,
        }
        for screen in model.screens
    ]


def _rest_methods_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": method.name,
            "qualified_name": method.qualified_name,
            "module": method.module,
            "api": method.api,
            "protocol": method.protocol,
            "http_method": method.http_method,
            "authentication": method.authentication,
            "roles": method.roles,
        }
        for method in model.rest_methods
    ]


def _consumed_apis_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": api.name,
            "qualified_name": api.qualified_name,
            "module": api.module,
            "base_url": redact_endpoint(api.base_url),
            "protocol": api.protocol,
        }
        for api in model.consumed_apis
    ]


def _site_properties_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": item.name,
            "qualified_name": item.qualified_name,
            "module": item.module,
            "data_type": item.data_type,
            # The value itself is a secret when the rule fires, so only its presence is stored.
            "has_default_value": bool(item.default_value),
        }
        for item in model.site_properties
    ]


def _queries_summary(model: OutSystemsModel) -> list[dict[str, Any]]:
    return [
        {
            "name": query.name,
            "qualified_name": query.qualified_name,
            "module": query.module,
            "kind": query.kind,
            "inline_parameters": query.inline_parameters,
        }
        for query in model.queries
    ]


def _coverage_summary(model: OutSystemsModel) -> dict[str, Any]:
    construct_counts: dict[str, int] = {}
    for module in model.modules:
        for name, count in module.construct_counts.items():
            construct_counts[name] = construct_counts.get(name, 0) + count
    complete = sum(module.coverage_status == "complete" for module in model.modules)
    partial = len(model.modules) - complete
    return {
        "status": "partial" if partial or model.export_diagnostics else "complete",
        "modules_total": len(model.modules),
        "modules_complete": complete,
        "modules_partial": partial,
        "construct_counts": construct_counts,
    }


def model_summary(model: OutSystemsModel) -> dict[str, Any]:
    """
    JSON-safe projection of the parsed model.

    Only the identity of each element and the security-relevant flags
    are kept, so the stored application record stays reviewable.
    """

    return {
        "name": model.name,
        "coverage": _coverage_summary(model),
        "modules": _modules_summary(model),
        "entities": _entities_summary(model),
        "screens": _screens_summary(model),
        "rest_methods": [
            item for item in _rest_methods_summary(model)
            if item["protocol"] == "REST"
        ],
        "soap_methods": [
            item for item in _rest_methods_summary(model)
            if item["protocol"] == "SOAP"
        ],
        "consumed_apis": _consumed_apis_summary(model),
        "site_properties": _site_properties_summary(model),
        "queries": _queries_summary(model),
        "roles": model.roles,
        "export_diagnostics": {
            "status": "partial" if model.export_diagnostics else "complete",
            "format_version": model.export_version,
            "warnings": list(model.export_diagnostics),
        },
    }


def analyze_model(data: dict[str, Any]) -> dict[str, Any]:
    """
    Parse an OutSystems application export and analyze its security.

    Returns the JSON-safe model projection plus normalized findings.
    """

    if not isinstance(data, dict):
        # ValueError so the route reports it as a 400 like every other
        # malformed upload, rather than an unexpected failure.
        raise ValueError(  # noqa: TRY004
            "OutSystems model JSON root must be an object."
        )

    model = OutSystemsModelParser(data).parse()

    if model.is_empty:
        if "modules_collection_malformed" in model.export_diagnostics:
            raise MalformedOutSystemsExportError(MALFORMED_MODULE_COLLECTION)
        raise EmptyModelError(EMPTY_MODEL)

    findings = to_findings(
        OutSystemsSecurityAnalyzer(model).analyze()
    )

    return {
        "model": model_summary(model),
        "findings": findings,
    }


__all__ = [
    "analyze_model",
    "model_summary",
]
