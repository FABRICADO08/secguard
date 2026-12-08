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


def _items(source: dict[str, Any], *names: str) -> list[dict[str, Any]]:
    value = _get(source, *names, default=[])

    if isinstance(value, dict):
        value = list(value.values())

    if not isinstance(value, list):
        return []

    return [item for item in value if isinstance(item, dict)]


def _names(value: Any) -> list[str]:
    """Role references may be plain strings or objects with a name."""

    if isinstance(value, dict):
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


class OutSystemsModelParser:
    """
    Reads an OutSystems application export into the flattened model.

    Unknown keys are ignored and missing collections are treated as
    empty, so a partial export still yields whatever it does describe.
    """

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document if isinstance(document, dict) else {}

    def parse(self) -> OutSystemsModel:
        export_version = _text(
            _get(self.document, "formatVersion", "format_version", "FormatVersion")
        ) or "legacy-unversioned"
        if export_version not in {"legacy-unversioned", "1", "1.0"}:
            raise UnsupportedModelVersionError(
                f"Unsupported OutSystems export format version '{export_version}'. "
                "Supported format versions: 1 and 1.0."
            )
        model = OutSystemsModel(
            name=_text(
                _get(
                    self.document,
                    "name",
                    "Name",
                    "application",
                    "Application",
                )
            ),
            export_version=export_version,
        )
        module_keys = ("modules", "Modules", "espaces", "eSpaces")
        if not any(key in self.document for key in module_keys):
            model.export_diagnostics.append("modules_collection_missing")

        for index, raw in enumerate(_items(
            self.document,
            "modules",
            "Modules",
            "espaces",
            "eSpaces",
        )):
            module = self._module(raw)
            if not module.name:
                model.export_diagnostics.append(
                    f"module_at_index_{index}_missing_name"
                )
            recognized = (
                "entities", "Entities", "screens", "Screens", "pages", "Pages",
                "exposedRestApis", "exposed_rest_apis", "ExposedRestApis",
                "restApis", "RestApis", "exposedSoapApis", "ExposedSoapApis",
                "exposedSoapWebServices", "ExposedSoapWebServices",
                "soapServices", "SoapServices", "soapApis", "SoapApis",
                "consumedRestApis", "consumed_rest_apis", "ConsumedRestApis",
                "consumedApis", "ConsumedApis", "siteProperties", "site_properties",
                "SiteProperties", "queries", "Queries",
            )
            if not any(key in raw for key in recognized):
                model.export_diagnostics.append(
                    f"module_{module.name or index}_has_no_recognized_security_collections"
                )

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

        return model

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
        return [
            ConsumedApi(
                name=_text(_get(item, "name", "Name")),
                module=module,
                base_url=_text(
                    _get(item, "baseUrl", "base_url", "BaseUrl", "url", "Url")
                ),
            )
            for item in _items(
                raw,
                "consumedRestApis",
                "consumed_rest_apis",
                "ConsumedRestApis",
                "consumedApis",
                "ConsumedApis",
            )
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
            is_public=_bool(
                _get(raw, "public", "Public", "isPublic", "IsPublic")
            ),
            expose_read_only=_bool(
                _get(
                    raw,
                    "exposeReadOnly",
                    "expose_read_only",
                    "ExposeReadOnly",
                )
            ),
            access_rules=self._entity_access_rules(raw),
            attributes=[
                Attribute(
                    name=_text(_get(item, "name", "Name")),
                    module=module,
                    entity=name,
                    data_type=_text(
                        _get(item, "dataType", "data_type", "DataType")
                    ),
                    is_encrypted=_bool(
                        _get(
                            item,
                            "isEncrypted",
                            "is_encrypted",
                            "IsEncrypted",
                            "encrypted",
                            "Encrypted",
                        )
                    ),
                )
                for item in _items(raw, "attributes", "Attributes")
            ],
        )


    def _entity_access_rules(self, raw: dict[str, Any]) -> list[EntityAccessRule]:
        value = _get(
            raw,
            "accessRules",
            "AccessRules",
            "rolePermissions",
            "RolePermissions",
            "permissions",
            "Permissions",
            default=[],
        )
        if isinstance(value, dict):
            items = [
                (
                    {"role": role, **permissions}
                    if isinstance(permissions, dict)
                    else {"role": role, "permissions": permissions}
                )
                for role, permissions in value.items()
            ]
        elif isinstance(value, list):
            items = [item for item in value if isinstance(item, dict)]
        else:
            items = []
        rules = []
        for item in items:
            permissions = _get(
                item, "permissions", "Permissions", "access", "Access", default=item
            )
            permission_map = permissions if isinstance(permissions, dict) else {}
            default_access = (
                permissions if isinstance(permissions, (list, str))
                else _get(permission_map, "permission", "Permission", "accessLevel", "AccessLevel")
            )
            role = _text(_get(item, "role", "Role", "roleName", "RoleName", "name", "Name"))
            if not role:
                continue
            write = _permission_enabled(
                _get(
                    permission_map, "write", "canWrite", "Write", "CanWrite",
                    default=default_access,
                ),
                "write",
            )
            rules.append(EntityAccessRule(
                role=role,
                can_read=_permission_enabled(
                    _get(
                        permission_map, "read", "canRead", "Read", "CanRead",
                        default=default_access,
                    ), "read"
                ),
                can_create=write or _permission_enabled(
                    _get(
                        permission_map, "create", "canCreate", "Create", "CanCreate",
                        default=default_access,
                    ), "create"
                ),
                can_update=write or _permission_enabled(
                    _get(
                        permission_map, "update", "canUpdate", "Update", "CanUpdate",
                        default=default_access,
                    ), "update"
                ),
                can_delete=write or _permission_enabled(
                    _get(
                        permission_map, "delete", "canDelete", "Delete", "CanDelete",
                        default=default_access,
                    ), "delete"
                ),
            ))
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
            inline_parameters=_names(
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
