# OutSystems security coverage

## Supported export contract

SecGuard currently accepts a normalized OutSystems model **JSON** document. It does not parse native binary `.oml` files or Service Studio archives directly.

| Input | Behavior | Status |
| --- | --- | --- |
| Legacy JSON without `formatVersion` | Parsed using the version-1 compatibility shape | Accepted as `legacy-unversioned` |
| JSON with `formatVersion: "1"` | Parsed using the version-1 contract | Supported |
| JSON with `formatVersion: "1.0"` | Parsed using the version-1.0 contract | Supported |
| Any other declared `formatVersion` | Rejected with an explicit unsupported-version error | `unsupported_version` |
| JSON with missing/empty module collections | Rejected as an empty or unsupported model | Not analyzed |
| Partial module JSON (for example, a module with no recognized security collections or no name) | Parsed where possible and returned with warnings | Application status `partial` |

The versioned fixtures in `tests/fixtures/outsystems_model_v1.json` and `tests/fixtures/outsystems_model_v1_0.json` validate SecGuard's JSON contract. They are synthetic compatibility fixtures, not claims that native OutSystems releases serialize their internal OML format this way.

## Parser coverage

| Model area | Parsed fields | Current analysis | Known limitation |
| --- | --- | --- | --- |
| Modules and roles | Module name/kind and role names | Role references are included in screen, REST/SOAP and entity evidence | No cross-module role inheritance graph |
| Entities | Public/read-only exposure, attributes, encryption flags and role access rules when supplied | Public write exposure; anonymous/everyone write access; sensitive unencrypted attributes | Entity permission shapes not recognized by the JSON contract are not inferred |
| Screens | Anonymous flag and assigned roles | OSSEC-101 | Screen widget/action trees and server-action authorization are not traversed |
| Exposed REST APIs | API/method authentication, HTTP verb and role allow-list | OSSEC-102 | Request/response schemas and per-record authorization are not inspected |
| Exposed SOAP services | Service/operation authentication and roles | OSSEC-102 | WSDL operations, message schemas and WS-Security policy are not parsed |
| Consumed REST APIs | Base URL | OSSEC-107 for plain HTTP | Environment-specific endpoint overrides are not resolved |
| Site properties | Name, type and whether a default value exists | OSSEC-104 for secret-like names with non-placeholder defaults | Secret detection is heuristic; actual values are never returned or stored in the model summary |
| Queries | Query kind, SQL text and inline-expanded parameters | OSSEC-106 for inline-expanded Advanced SQL parameters | No full SQL parser, data-flow analysis or dynamic string-concatenation proof |

## Rule catalogue

| Rule | Severity | Evidence and scope |
| --- | --- | --- |
| OSSEC-101 | High | Screen identity, anonymous-access flag and assigned roles |
| OSSEC-102 | Critical | REST/SOAP operation, HTTP verb where applicable, authentication setting and roles; a role list does not replace authentication |
| OSSEC-103 | Medium | Public entity identity, read-only flag and parsed roles with write permissions |
| OSSEC-104 | High | Secret-like site-property name and presence of a non-placeholder default; secret value is redacted |
| OSSEC-105 | High for credentials; medium for personal data | Sensitive attribute name/type and encryption flag |
| OSSEC-106 | Critical | Advanced SQL query identity and parameters marked for inline expansion |
| OSSEC-107 | Medium | Consumed API identity and plain-HTTP base URL |
| OSSEC-108 | High | Public entity plus explicit create/update/delete permission for Anonymous, Everyone or All roles |

## Partial-export and version diagnostics

The parser records the declared JSON format version and warnings for modules with missing names or no recognized security collections. The API marks those applications as `partial`, rather than `analyzed`. A declared unsupported format version returns an explicit 400 response and is never treated as a clean scan.

## Secret handling

- Site-property values are used only during analysis; the model summary records `has_default_value`, never the value.
- Empty, numeric, boolean, common placeholder and environment/vault-reference defaults are not reported as embedded credentials.
- Sensitive attribute names are heuristic indicators. The analyzer skips attributes explicitly marked encrypted.
- Findings include matched names/categories and configuration evidence, not secret values.

## Explicit gaps

- Native OML parsing and a verified mapping from actual Service Studio releases to the normalized JSON contract.
- Full module-role inheritance and effective permission resolution across all entity permission representations.
- Screen widget trees, client/server action flows, data-action authorization and per-record access checks.
- REST/SOAP request schema validation, WSDL security policy and method-level business authorization.
- SQL AST parsing, dynamic SQL string data-flow and aggregate/query access-path analysis.
- Sanitized real exports from each supported OutSystems release. The synthetic v1/v1.0 fixtures validate SecGuard's contract only.
