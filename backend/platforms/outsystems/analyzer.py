from __future__ import annotations

import hashlib
import re
from typing import Any

from backend.rules.generic.clientside import SECRET_PATTERNS as CREDENTIAL_VALUE_PATTERNS, is_placeholder
from backend.risk.confidence import TENTATIVE
from backend.platforms.outsystems.urls import redact_endpoint
from backend.platforms.outsystems.model import (
    Attribute,
    ConsumedApi,
    Entity,
    OutSystemsModel,
    Query,
    RestMethod,
    Screen,
    SiteProperty,
)

# Authentication values that leave an exposed method open to anyone.
OPEN_AUTHENTICATION = frozenset({"", "none", "anonymous", "public"})

# Query kinds that run a statement; aggregates always bind their parameters.
SQL_QUERY_KINDS = frozenset(
    {"advanced", "advancedsql", "advanced sql", "sql", "sqlquery", "sql query"}
)

SECRET_PATTERNS = (
    r"password",
    r"passwd",
    r"secret",
    r"credential",
    r"api.?key",
    r"access.?key",
    r"private.?key",
    r"token",
    r"connection.?string",
)

SAFE_SECRET_NAME_PATTERNS = (
    r"token.?expiry",
    r"token.?lifetime",
    r"password.?policy",
    r"password.?length",
    r"key.?length",
)

ANONYMOUS_ROLES = frozenset({"anonymous", "everyone", "all users", "all"})

PERSONAL_PATTERNS = (
    r"e.?mail",
    r"phone",
    r"mobile",
    r"address",
    r"date.?of.?birth",
    r"\bdob\b",
    r"national.?id",
    r"id.?number",
    r"passport",
    r"tax.?number",
    r"credit.?card",
    r"card.?number",
    r"bank.?account",
    r"account.?number",
    r"iban",
    r"salary",
)


def _safe_default_value(value: str) -> bool:
    normalized = str(value or "").strip().lower()
    if not normalized:
        return True
    if normalized in {
        "none", "null", "false", "true", "0", "1", "changeme",
        "change-me", "replace-me", "replace_me", "placeholder", "todo",
        "not-set", "unset", "n/a",
    }:
        return True
    if re.fullmatch(r"[-+]?\d+(?:\.\d+)?", normalized):
        return True
    return bool(
        re.fullmatch(r"(?:\$\{[^}]+\}|#\{[^}]+\}|env:[^\s]+|vault://[^\s]+)", normalized)
    )


def _matches(value: str, patterns: tuple[str, ...]) -> str:
    """Return the pattern a name matches, or an empty string."""

    normalized = re.sub(r"[\s\-_]+", "", str(value or "").lower())

    for pattern in patterns:

        if re.search(pattern, normalized, re.IGNORECASE):
            return pattern

    return ""


def _public_entity_write_finding(entity: Entity) -> dict[str, Any] | None:
    if not entity.is_public or entity.expose_read_only:
        return None
    write_roles = [
        rule.role for rule in entity.access_rules
        if rule.can_create or rule.can_update or rule.can_delete
    ]
    return {
        "rule_id": "OSSEC-103",
        "severity": "medium",
        "location": entity.qualified_name,
        "module": entity.module,
        "risk": (
            f"Entity '{entity.qualified_name}' is public with write access, "
            "so consuming modules can modify its records without going "
            "through the owning module's server actions."
        ),
        "recommendation": (
            "Set 'Expose Read Only' where consumers only need reads, or "
            "expose narrowly scoped server actions for writes so the owning "
            "module retains validation and invariants."
        ),
        "evidence": {
            "public": entity.is_public,
            "expose_read_only": entity.expose_read_only,
            "roles_with_write_access": write_roles,
        },
    }


def _anonymous_write_rules(entity: Entity) -> list[Any]:
    return [
        rule for rule in entity.access_rules
        if rule.role.strip().lower() in ANONYMOUS_ROLES
        and (rule.can_create or rule.can_update or rule.can_delete)
    ]


def _anonymous_write_evidence(rules: list[Any]) -> dict[str, Any]:
    return {
        "roles": [rule.role for rule in rules],
        "write_permissions": [
            {
                "role": rule.role,
                "create": rule.can_create,
                "update": rule.can_update,
                "delete": rule.can_delete,
            }
            for rule in rules
        ],
    }


def _anonymous_read_rules(entity: Entity) -> list[Any]:
    return [
        rule for rule in entity.access_rules
        if rule.role.strip().lower() in ANONYMOUS_ROLES and rule.can_read
    ]


def _sensitive_attribute_names(entity: Entity) -> list[str]:
    return [
        attribute.qualified_name
        for attribute in entity.attributes
        if _matches(attribute.name, SECRET_PATTERNS)
        or _matches(attribute.name, PERSONAL_PATTERNS)
    ]


def _anonymous_entity_read_finding(entity: Entity) -> dict[str, Any] | None:
    if not entity.is_public:
        return None
    rules = _anonymous_read_rules(entity)
    attributes = _sensitive_attribute_names(entity)
    if not rules or not attributes:
        return None
    return {
        "rule_id": "OSSEC-109",
        "severity": "high",
        "location": entity.qualified_name,
        "module": entity.module,
        "risk": (
            f"Public entity '{entity.qualified_name}' grants anonymous read access "
            "to attributes whose names indicate credentials or personal data."
        ),
        "recommendation": (
            "Remove anonymous read permission or expose a dedicated server action "
            "that returns only the minimum fields required by the public use case."
        ),
        "evidence": {
            "roles": [rule.role for rule in rules],
            "sensitive_attributes": attributes,
            "expose_read_only": entity.expose_read_only,
        },
        "confidence": TENTATIVE,
    }


def _credential_value_match(value: str) -> str:
    if not value or is_placeholder(value):
        return ""
    return next(
        (
            label
            for label, pattern in CREDENTIAL_VALUE_PATTERNS
            if pattern.search(value)
        ),
        "",
    )


def _anonymous_entity_write_finding(entity: Entity) -> dict[str, Any] | None:
    if not entity.is_public or entity.expose_read_only:
        return None
    rules = _anonymous_write_rules(entity)
    if not rules:
        return None
    return {
        "rule_id": "OSSEC-108",
        "severity": "high",
        "location": entity.qualified_name,
        "module": entity.module,
        "risk": (
            f"Public entity '{entity.qualified_name}' grants create, update "
            "or delete access to an anonymous or everyone role."
        ),
        "recommendation": (
            "Remove anonymous write permissions. Require an authenticated "
            "role and route mutations through server actions that validate "
            "ownership and input."
        ),
        "evidence": _anonymous_write_evidence(rules),
    }


class OutSystemsSecurityAnalyzer:
    """
    Evaluates the parsed OutSystems model against the platform rules.

    Each rule returns raw dictionaries; `findings.to_findings` maps them
    onto the normalized schema shared with the generic scanner.
    """

    def __init__(self, model: OutSystemsModel) -> None:
        self.model = model

    def analyze(self) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []

        for screen in self.model.screens:
            findings.extend(self._screen(screen))

        for method in self.model.rest_methods:
            findings.extend(self._rest_method(method))

        for entity in self.model.entities:
            findings.extend(self._entity(entity))

            for attribute in entity.attributes:
                findings.extend(self._attribute(entity, attribute))

        for site_property in self.model.site_properties:
            findings.extend(self._site_property(site_property))
            findings.extend(self._site_property_value(site_property))

        for query in self.model.queries:
            findings.extend(self._query(query))

        for api in self.model.consumed_apis:
            findings.extend(self._consumed_api(api))

        return findings

    # --------------------------------------------------------
    # Rules
    # --------------------------------------------------------

    def _screen(self, screen: Screen) -> list[dict[str, Any]]:
        if screen.roles and not screen.is_anonymous:
            return []

        return [
            {
                "rule_id": "OSSEC-101",
                "severity": "high",
                "location": screen.qualified_name,
                "module": screen.module,
                "risk":
                    f"Screen '{screen.qualified_name}' has no role "
                    "assigned, so it is reachable without signing in "
                    "and every action and data source on it runs "
                    "unauthenticated.",
                "recommendation":
                    "Assign the roles allowed to open this screen, or "
                    "keep it anonymous deliberately and move the data "
                    "it reads behind a protected server action.",
                "evidence": {
                    "anonymous": screen.is_anonymous,
                    "roles": screen.roles,
                },
            }
        ]

    def _rest_method(self, method: RestMethod) -> list[dict[str, Any]]:
        authentication = method.authentication.strip().lower()

        if authentication not in OPEN_AUTHENTICATION:
            return []

        return [
            {
                "rule_id": "OSSEC-102",
                "severity": "critical",
                "location": method.qualified_name,
                "module": method.module,
                "risk":
                    f"Exposed {method.protocol} method '{method.qualified_name}' "
                    "requires no authentication, so anyone who can "
                    "reach the environment can call it directly, "
                    "bypassing the screens that normally guard it.",
                "recommendation":
                    "Set the API or method to use basic, token or "
                    "custom authentication and check the caller's "
                    "roles in OnAuthentication.",
                "evidence": {
                    "http_method": method.http_method,
                    "authentication": method.authentication,
                    "roles": method.roles,
                    "protocol": method.protocol,
                },
            }
        ]

    def _entity(self, entity: Entity) -> list[dict[str, Any]]:
        return [
            finding
            for finding in (
                _public_entity_write_finding(entity),
                _anonymous_entity_write_finding(entity),
                _anonymous_entity_read_finding(entity),
            )
            if finding is not None
        ]

    def _attribute(
        self,
        entity: Entity,
        attribute: Attribute,
    ) -> list[dict[str, Any]]:
        if attribute.is_encrypted:
            return []

        secret = _matches(attribute.name, SECRET_PATTERNS)
        personal = _matches(attribute.name, PERSONAL_PATTERNS)

        if not secret and not personal:
            return []

        return [
            {
                "rule_id": "OSSEC-105",
                "severity": "high" if secret else "medium",
                "location": attribute.qualified_name,
                "module": entity.module,
                "risk":
                    f"Attribute '{attribute.qualified_name}' looks "
                    "sensitive but is stored unencrypted, so anyone "
                    "with database or service-centre access reads it "
                    "in clear text.",
                "recommendation":
                    "Encrypt the attribute, or hash it if it only ever "
                    "needs to be compared, and restrict which modules "
                    "may read the entity.",
                "evidence": {
                    "data_type": attribute.data_type,
                    "matched": secret or personal,
                    "category": "credential" if secret else "personal",
                },
            }
        ]

    def _site_property(
        self,
        site_property: SiteProperty,
    ) -> list[dict[str, Any]]:
        if not site_property.default_value or _safe_default_value(site_property.default_value):
            return []
        if not _matches(site_property.name, SECRET_PATTERNS):
            return []
        if _matches(site_property.name, SAFE_SECRET_NAME_PATTERNS):
            return []
        return [
            {
                "rule_id": "OSSEC-104",
                "severity": "high",
                "location": site_property.qualified_name,
                "module": site_property.module,
                "risk": (
                    f"Site property '{site_property.qualified_name}' "
                    "ships with a secret as its default value, so the "
                    "credential lives in the module's source and in "
                    "every environment it is published to."
                ),
                "recommendation": (
                    "Clear the default value and set the secret per "
                    "environment in Service Center, or read it from a "
                    "vault at runtime."
                ),
                "evidence": {
                    "data_type": site_property.data_type,
                    "has_default_value": True,
                },
            }
        ]

    def _site_property_value(self, site_property: SiteProperty) -> list[dict[str, Any]]:
        value = site_property.default_value
        if not value or _safe_default_value(value):
            return []
        if (
            _matches(site_property.name, SECRET_PATTERNS)
            and not _matches(site_property.name, SAFE_SECRET_NAME_PATTERNS)
        ):
            return []
        credential_type = _credential_value_match(value)
        if not credential_type:
            return []
        fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]
        return [
            {
                "rule_id": "OSSEC-110",
                "severity": "high",
                "location": site_property.qualified_name,
                "module": site_property.module,
                "risk": (
                    f"Site property '{site_property.qualified_name}' contains a "
                    "credential-shaped default value even though its name is not sensitive."
                ),
                "recommendation": (
                    "Rotate or revoke the credential, remove it from the default value, "
                    "and inject it through the environment's secret store."
                ),
                "evidence": {
                    "credential_type": credential_type,
                    "fingerprint": fingerprint,
                    "evidence_redacted": True,
                    "has_default_value": True,
                },
                "confidence": TENTATIVE,
            }
        ]

    def _query(self, query: Query) -> list[dict[str, Any]]:
        if not query.inline_parameters:
            return []

        kind = query.kind.strip().lower()

        if kind and kind not in SQL_QUERY_KINDS:
            return []

        return [
            {
                "rule_id": "OSSEC-106",
                "severity": "critical",
                "location": query.qualified_name,
                "module": query.module,
                "risk":
                    f"Advanced SQL '{query.qualified_name}' expands "
                    f"{', '.join(query.inline_parameters)} inline, so "
                    "the parameter value becomes part of the statement "
                    "and a crafted value changes the query.",
                "recommendation":
                    "Turn off 'Expand Inline' so the parameter is "
                    "bound, or validate the value against a fixed list "
                    "when it must be a column or table name.",
                "evidence": {
                    "kind": query.kind,
                    "inline_parameters": query.inline_parameters,
                },
            }
        ]

    def _consumed_api(self, api: ConsumedApi) -> list[dict[str, Any]]:
        if not api.base_url.lower().startswith("http://"):
            return []

        return [
            {
                "rule_id": "OSSEC-107",
                "severity": "medium",
                "location": api.qualified_name,
                "module": api.module,
                "risk":
                    f"Consumed API '{api.qualified_name}' is called "
                    "over plain HTTP, so its payloads and any "
                    "credentials it sends travel unencrypted.",
                "recommendation":
                    "Point the effective URL at the HTTPS endpoint and "
                    "keep certificate validation on.",
                "evidence": {
                    "base_url": redact_endpoint(api.base_url),
                    "protocol": api.protocol,
                },
            }
        ]


__all__ = [
    "OPEN_AUTHENTICATION",
    "OutSystemsSecurityAnalyzer",
]
