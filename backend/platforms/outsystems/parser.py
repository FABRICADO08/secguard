from __future__ import annotations

from typing import Any

from backend.platforms.errors import UnsupportedModelVersionError

from backend.platforms.outsystems.model import (
    Attribute,
    ConsumedApi,
    Entity,
    EntityAccessRule,
    Module,
    OutSystemsModel,
    Query,
    RestMethod,
    Screen,
    SiteProperty,
)


def _get(source: dict[str, Any], *names: str, default: Any = None) -> Any:
    """
    Read the first present key.

    Exports differ in casing between the Service Studio, the Lifetime API
    and hand-written documents, so every field is looked up under each
    spelling it is known by.
    """

    for name in names:

        if name in source:
            value = source[name]

            if value is not None:
                return value

    return default


def _text(value: Any) -> str:
    return str(value or "").strip()


def _bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y"}

    return bool(value)



MODULE_COVERAGE_COLLECTIONS = {
    "entities": ("entities", "Entities"),
    "screens": ("screens", "Screens", "pages", "Pages"),
    "exposed_rest_apis": ("exposedRestApis", "exposed_rest_apis", "ExposedRestApis", "restApis", "RestApis"),
    "exposed_soap_apis": ("exposedSoapApis", "ExposedSoapApis", "exposedSoapWebServices", "ExposedSoapWebServices", "soapServices", "SoapServices", "soapApis", "SoapApis"),
    "consumed_rest_apis": ("consumedRestApis", "consumed_rest_apis", "ConsumedRestApis", "consumedApis", "ConsumedApis"),
    "consumed_soap_apis": ("consumedSoapApis", "consumed_soap_apis", "ConsumedSoapApis", "consumedSoapWebServices", "consumed_soap_web_services", "ConsumedSoapWebServices"),
    "site_properties": ("siteProperties", "site_properties", "SiteProperties"),
    "queries": ("queries", "Queries"),
    "roles": ("roles", "Roles"),
}


MODULE_SECURITY_COLLECTIONS = (
    "entities", "Entities", "screens", "Screens", "pages", "Pages",
    "exposedRestApis", "exposed_rest_apis", "ExposedRestApis",
    "restApis", "RestApis", "exposedSoapApis", "ExposedSoapApis",
    "exposedSoapWebServices", "ExposedSoapWebServices",
    "soapServices", "SoapServices", "soapApis", "SoapApis",
    "consumedRestApis", "consumed_rest_apis", "ConsumedRestApis",
    "consumedSoapApis", "consumed_soap_apis", "ConsumedSoapApis",
    "consumedSoapWebServices", "consumed_soap_web_services", "ConsumedSoapWebServices",
    "consumedApis", "ConsumedApis", "siteProperties", "site_properties",
    "SiteProperties", "queries", "Queries",
)


def _entity_access_items(raw: dict[str, Any]) -> list[dict[str, Any]]:
    value = _get(
        raw, "accessRules", "AccessRules", "rolePermissions", "RolePermissions",
        "permissions", "Permissions", default=[],
    )
    if isinstance(value, dict):
        return [
            (
                {"role": role, **permissions}
                if isinstance(permissions, dict)
                else {"role": role, "permissions": permissions}
            )
            for role, permissions in value.items()
        ]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _entity_access_rule(item: dict[str, Any]) -> EntityAccessRule | None:
    role = _text(_get(item, "role", "Role", "roleName", "RoleName", "name", "Name"))
    if not role:
        return None
    permissions = _get(item, "permissions", "Permissions", "access", "Access", default=item)
    permission_map = permissions if isinstance(permissions, dict) else {}
    default_access = (
        permissions if isinstance(permissions, (list, str))
        else _get(permission_map, "permission", "Permission", "accessLevel", "AccessLevel")
    )
    return _build_entity_access_rule(role, permission_map, default_access)


def _build_entity_access_rule(
    role: str, permissions: dict[str, Any], default_access: Any
) -> EntityAccessRule:
    write = _permission_enabled(
        _get(permissions, "write", "canWrite", "Write", "CanWrite", default=default_access),
        "write",
    )
    return EntityAccessRule(
        role=role,
        can_read=_permission_enabled(
            _get(permissions, "read", "canRead", "Read", "CanRead", default=default_access),
            "read",
        ),
        can_create=write or _permission_enabled(
            _get(permissions, "create", "canCreate", "Create", "CanCreate", default=default_access),
            "create",
        ),
        can_update=write or _permission_enabled(
            _get(permissions, "update", "canUpdate", "Update", "CanUpdate", default=default_access),
            "update",
        ),
        can_delete=write or _permission_enabled(
            _get(permissions, "delete", "canDelete", "Delete", "CanDelete", default=default_access),
            "delete",
        ),
    )


def _permission_enabled(value: Any, permission: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, list):
        return any(_permission_enabled(item, permission) for item in value)
    normalized = _text(value).lower().replace("_", "").replace("-", "").replace(" ", "")
    if normalized in {"true", "1", "yes", "enabled", "allow", "allowed"}:
        return True
    if normalized in {"false", "0", "no", "disabled", "deny", "denied", "none", ""}:
        return False
    if permission == "read":
        return normalized in {"read", "readonly", "readwrite", "full", "all"}
    return normalized in {"write", "readwrite", "full", "all", permission}


def _contains_non_object_entries(value: Any) -> bool:
    return isinstance(value, list) and any(
        not isinstance(item, dict) for item in value
    )


def _items(source: dict[str, Any], *names: str) -> list[dict[str, Any]]:
    value = _get(source, *names, default=[])

    if isinstance(value, dict):
        value = list(value.values())

    if not isinstance(value, list):
        return []

    return [item for item in value if isinstance(item, dict)]


def _names(value: Any) -> list[str]:
    """Role and parameter references may be strings, lists or named objects."""

    if isinstance(value, str):
        value = [value]
    elif isinstance(value, dict):
        value = list(value.values())

    if not isinstance(value, list):
        return []

    names = []

    for item in value:

        if isinstance(item, dict):
            item = _get(item, "name", "Name", "role", "Role", default="")

        name = _text(item)

        if name:
            names.append(name)

    return names


def _inline_parameter_names(value: Any) -> list[str]:
    """Read inline-parameter names from list, scalar, named object or mapping."""
    if isinstance(value, dict):
        if any(key in value for key in ("name", "Name", "parameter", "Parameter")):
            return _names(value)
        if value and all(
            isinstance(enabled, (bool, int, str)) for enabled in value.values()
        ):
            return [
                str(name)
                for name, enabled in value.items()
                if _bool(enabled)
            ]
    return _names(value)




class OutSystemsModelParser:
    """
    Reads an OutSystems application export into the flattened model.

    Unknown keys are ignored and missing collections are treated as
    empty, so a partial export still yields whatever it does describe.
    """

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document if isinstance(document, dict) else {}

    def parse(self) -> OutSystemsModel:
        model = self._new_model()
        self._parse_modules(model)
        return model

    def _parse_modules(self, model: OutSystemsModel) -> None:
        raw_collection = _get(
            self.document, "modules", "Modules", "espaces", "eSpaces", default=[]
        )
        if not isinstance(raw_collection, (list, dict)):
            model.export_diagnostics.append("modules_collection_malformed")
            return

        raw_modules = (
            list(raw_collection.values()) if isinstance(raw_collection, dict)
            else raw_collection
        )
        for index, raw in enumerate(raw_modules):
            if not isinstance(raw, dict):
                model.export_diagnostics.append(
                    f"module_at_index_{index}_is_not_an_object"
                )
                continue
            module = self._module(raw)
            model.export_diagnostics.extend(self._module_diagnostics(raw, module, index))
            self._append_module(model, module)

    def _export_version(self) -> str:
        version = _text(
            _get(self.document, "formatVersion", "format_version", "FormatVersion")
        ) or "legacy-unversioned"
        if version not in {"legacy-unversioned", "1", "1.0"}:
            raise UnsupportedModelVersionError(
                f"Unsupported OutSystems export format version '{version}'. "
                "Supported format versions: 1 and 1.0."
            )
        return version

    def _new_model(self) -> OutSystemsModel:
        model = OutSystemsModel(
            name=_text(
                _get(self.document, "name", "Name", "application", "Application")
            ),
            export_version=self._export_version(),
        )
        module_keys = ("modules", "Modules", "espaces", "eSpaces")
        if not any(key in self.document for key in module_keys):
            model.export_diagnostics.append("modules_collection_missing")
        return model

    def _raw_modules(self) -> list[dict[str, Any]]:
        return _items(self.document, "modules", "Modules", "espaces", "eSpaces")

    def _module_diagnostics(
        self, raw: dict[str, Any], module: Module, index: int
    ) -> list[str]:
        warnings = []
        if not module.name:
            warnings.append(f"module_at_index_{index}_missing_name")
        recognized = [key for key in MODULE_SECURITY_COLLECTIONS if key in raw]
        if not recognized:
            warnings.append(
                f"module_{module.name or index}_has_no_recognized_security_collections"
            )
        warnings.extend(self._module_coverage(raw, module, index))
        module.coverage_limitations = warnings
        module.coverage_status = "partial" if warnings else "complete"
        module.construct_counts = self._construct_counts(module)
        return warnings

    @staticmethod
    def _coverage_collection_values(
        collection: str, value: Any
    ) -> tuple[str, int, int]:
        if collection == "roles" and isinstance(value, str):
            return "complete", 1, 0
        if not isinstance(value, (list, dict)):
            return "malformed", 0, 0
        items = list(value.values()) if isinstance(value, dict) else value
        invalid = sum(
            not isinstance(item, dict)
            and not (collection == "roles" and isinstance(item, str))
            for item in items
        )
        return ("partial" if invalid else "complete"), len(items) - invalid, invalid

    @staticmethod
    def _coverage_warning(module_name: str, collection: str, status: str) -> str | None:
        if status == "not_provided":
            return f"module_{module_name}_collection_{collection}_not_provided"
        if status == "malformed":
            return f"module_{module_name}_collection_{collection}_is_malformed"
        if status == "partial":
            return f"module_{module_name}_collection_{collection}_contains_non_object_entries"
        return None

    @staticmethod
    def _collection_coverage_entry(
        raw: dict[str, Any], collection: str, aliases: tuple[str, ...], module_name: str
    ) -> tuple[dict[str, Any], str | None]:
        source_key = next((key for key in aliases if key in raw), None)
        if source_key is None:
            status, count, invalid = "not_provided", 0, 0
        else:
            status, count, invalid = OutSystemsModelParser._coverage_collection_values(
                collection, raw[source_key]
            )
        entry = {
            "status": status,
            "source_key": source_key,
            "items": count,
            "invalid_entries": invalid,
        }
        warning = OutSystemsModelParser._coverage_warning(module_name, collection, status)
        return entry, warning

    @staticmethod
    def _module_coverage(
        raw: dict[str, Any], module: Module, index: int
    ) -> list[str]:
        coverage = {}
        warnings = []
        module_name = module.name or str(index)
        for collection, aliases in MODULE_COVERAGE_COLLECTIONS.items():
            entry, warning = OutSystemsModelParser._collection_coverage_entry(
                raw, collection, aliases, module_name
            )
            coverage[collection] = entry
            if warning:
                warnings.append(warning)
        module.collection_coverage = coverage
        return warnings

    @staticmethod
    def _construct_counts(module: Module) -> dict[str, int]:
        return {
            "entities": len(module.entities),
            "attributes": sum(len(entity.attributes) for entity in module.entities),
            "screens": len(module.screens),
            "rest_methods": sum(method.protocol == "REST" for method in module.rest_methods),
            "soap_methods": sum(method.protocol == "SOAP" for method in module.rest_methods),
            "consumed_apis": len(module.consumed_apis),
            "site_properties": len(module.site_properties),
            "queries": len(module.queries),
            "roles": len(module.roles),
        }

    @staticmethod
    def _append_module(model: OutSystemsModel, module: Module) -> None:
        model.modules.append(module)
        model.entities.extend(module.entities)
        model.screens.extend(module.screens)
        model.rest_methods.extend(module.rest_methods)
        model.consumed_apis.extend(module.consumed_apis)
        model.site_properties.extend(module.site_properties)
        model.queries.extend(module.queries)
        for role in module.roles:
            if role not in model.roles:
                model.roles.append(role)

    def _module(self, raw: dict[str, Any]) -> Module:
        name = _text(_get(raw, "name", "Name"))

        module = Module(
            name=name,
            kind=_text(_get(raw, "kind", "Kind", "type", "Type")),
            roles=_names(_get(raw, "roles", "Roles")),
        )

        module.entities = [
            self._entity(item, name)
            for item in _items(raw, "entities", "Entities")
        ]

        module.screens = [
            self._screen(item, name)
            for item in _items(raw, "screens", "Screens", "pages", "Pages")
        ]

        module.rest_methods = self._rest_methods(raw, name)
        module.rest_methods.extend(self._soap_methods(raw, name))

        module.consumed_apis = self._consumed_apis(raw, name)
        module.site_properties = self._site_properties(raw, name)
        module.queries = [
            self._query(item, name)
            for item in _items(raw, "queries", "Queries")
        ]

        return module

    def _consumed_apis(self, raw: dict[str, Any], module: str) -> list[ConsumedApi]:
        collections = (
            (
                "REST",
                (
                    "consumedRestApis", "consumed_rest_apis", "ConsumedRestApis",
                    "consumedApis", "ConsumedApis",
                ),
            ),
            (
                "SOAP",
                (
                    "consumedSoapApis", "consumed_soap_apis", "ConsumedSoapApis",
                    "consumedSoapWebServices", "ConsumedSoapWebServices",
                ),
            ),
        )
        return [
            ConsumedApi(
                name=_text(_get(item, "name", "Name")),
                module=module,
                base_url=_text(
                    _get(item, "baseUrl", "base_url", "BaseUrl", "url", "Url")
                ),
                protocol=_text(_get(item, "protocol", "Protocol")) or protocol,
            )
            for protocol, keys in collections
            for item in _items(raw, *keys)
        ]

    def _site_properties(
        self,
        raw: dict[str, Any],
        module: str,
    ) -> list[SiteProperty]:
        return [
            SiteProperty(
                name=_text(_get(item, "name", "Name")),
                module=module,
                data_type=_text(_get(item, "dataType", "data_type", "DataType")),
                default_value=_text(
                    _get(item, "defaultValue", "default_value", "DefaultValue", "value", "Value")
                ),
            )
            for item in _items(raw, "siteProperties", "site_properties", "SiteProperties")
        ]

    def _entity(self, raw: dict[str, Any], module: str) -> Entity:
        name = _text(_get(raw, "name", "Name"))
        return Entity(
            name=name,
            module=module,
            is_public=self._entity_public(raw),
            expose_read_only=self._entity_read_only(raw),
            access_rules=self._entity_access_rules(raw),
            attributes=self._entity_attributes(raw, module, name),
        )

    @staticmethod
    def _entity_public(raw: dict[str, Any]) -> bool:
        return _bool(_get(raw, "public", "Public", "isPublic", "IsPublic"))

    @staticmethod
    def _entity_read_only(raw: dict[str, Any]) -> bool:
        return _bool(_get(raw, "exposeReadOnly", "expose_read_only", "ExposeReadOnly"))

    @staticmethod
    def _entity_attributes(raw: dict[str, Any], module: str, entity: str) -> list[Attribute]:
        return [
            Attribute(
                name=_text(_get(item, "name", "Name")),
                module=module,
                entity=entity,
                data_type=_text(_get(item, "dataType", "data_type", "DataType")),
                is_encrypted=_bool(_get(
                    item, "isEncrypted", "is_encrypted", "IsEncrypted",
                    "encrypted", "Encrypted",
                )),
            )
            for item in _items(raw, "attributes", "Attributes")
        ]

    def _entity_access_rules(self, raw: dict[str, Any]) -> list[EntityAccessRule]:
        rules = []
        for item in _entity_access_items(raw):
            rule = _entity_access_rule(item)
            if rule is not None:
                rules.append(rule)
        return rules


    def _screen(self, raw: dict[str, Any], module: str) -> Screen:
        roles = _names(_get(raw, "roles", "Roles"))

        anonymous = _bool(
            _get(
                raw,
                "anonymous",
                "Anonymous",
                "isAnonymous",
                "IsAnonymous",
                "allowAnonymous",
                "AllowAnonymous",
            )
        )

        return Screen(
            name=_text(_get(raw, "name", "Name")),
            module=module,
            is_anonymous=anonymous,
            roles=roles,
        )

    def _rest_methods(
        self,
        raw: dict[str, Any],
        module: str,
    ) -> list[RestMethod]:
        methods = []

        for api in _items(
            raw,
            "exposedRestApis",
            "exposed_rest_apis",
            "ExposedRestApis",
            "restApis",
            "RestApis",
        ):
            api_name = _text(_get(api, "name", "Name"))

            api_authentication = _text(
                _get(api, "authentication", "Authentication")
            )

            api_roles = _names(_get(api, "roles", "Roles"))

            for item in _items(api, "methods", "Methods"):

                methods.append(
                    RestMethod(
                        name=_text(_get(item, "name", "Name")),
                        api=api_name,
                        module=module,
                        http_method=_text(
                            _get(
                                item,
                                "httpMethod",
                                "http_method",
                                "HttpMethod",
                                "verb",
                            )
                        ),
                        authentication=_text(
                            _get(item, "authentication", "Authentication")
                        )
                        or api_authentication,
                        roles=_names(_get(item, "roles", "Roles"))
                        or api_roles,
                        protocol="REST",
                    )
                )

        return methods


    def _soap_methods(
        self,
        raw: dict[str, Any],
        module: str,
    ) -> list[RestMethod]:
        methods = []
        for api in _items(
            raw,
            "exposedSoapApis",
            "ExposedSoapApis",
            "exposedSoapWebServices",
            "ExposedSoapWebServices",
            "soapServices",
            "SoapServices",
            "soapApis",
            "SoapApis",
        ):
            api_name = _text(_get(api, "name", "Name"))
            api_authentication = _text(
                _get(api, "authentication", "Authentication")
            )
            api_roles = _names(_get(api, "roles", "Roles"))
            for item in _items(api, "methods", "Methods", "operations", "Operations"):
                methods.append(RestMethod(
                    name=_text(_get(item, "name", "Name")),
                    api=api_name,
                    module=module,
                    authentication=(
                        _text(_get(item, "authentication", "Authentication"))
                        or api_authentication
                    ),
                    roles=_names(_get(item, "roles", "Roles")) or api_roles,
                    protocol="SOAP",
                ))
        return methods

    def _query(self, raw: dict[str, Any], module: str) -> Query:
        return Query(
            name=_text(_get(raw, "name", "Name")),
            module=module,
            kind=_text(_get(raw, "kind", "Kind", "type", "Type")),
            sql=_text(_get(raw, "sql", "Sql", "SQL", "statement")),
            inline_parameters=_inline_parameter_names(
                _get(
                    raw,
                    "expandInline",
                    "expand_inline",
                    "ExpandInline",
                    "inlineParameters",
                )
            ),
        )


__all__ = ["OutSystemsModelParser"]
