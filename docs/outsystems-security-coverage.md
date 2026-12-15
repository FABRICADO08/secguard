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
| Entities | Public/read-only exposure, attributes, encryption flags and role access rules supplied as lists or role-to-permission maps | Public write exposure; anonymous/everyone write access; anonymous reads of sensitive-named attributes; sensitive unencrypted attributes | Unrecognized permission shapes are not inferred; anonymous-read findings remain tentative because attribute sensitivity is name-based |
| Screens | Anonymous flag and assigned roles | OSSEC-101 | Screen widget/action trees and server-action authorization are not traversed |
| Exposed REST APIs | API/method authentication, HTTP verb and role allow-list | OSSEC-102 | Request/response schemas and per-record authorization are not inspected |
| Exposed SOAP services | Service/operation authentication and roles | OSSEC-102 | WSDL operations, message schemas and WS-Security policy are not parsed |
| Consumed REST/SOAP APIs | Base URL and protocol | OSSEC-107 for plain HTTP endpoints, including consumed SOAP services | Environment-specific endpoint overrides are not resolved; URL user-info, query and fragment components are redacted before evidence or persistence |
| Site properties | Name, type and whether a default value exists | OSSEC-104 for secret-like names; OSSEC-110 for provider-shaped credential values under otherwise neutral names | Secret-value matches are tentative and fingerprint-only; actual values are never returned or stored in the model summary |
| Queries | Query kind, SQL text and inline-expanded parameters | OSSEC-106 for inline-expanded Advanced SQL parameters | No full SQL parser, data-flow analysis or dynamic string-concatenation proof |

## Rule catalogue

| Rule | Severity | Evidence and scope |
| --- | --- | --- |
| OSSEC-101 | High | Screen identity, anonymous-access flag and assigned roles |
| OSSEC-102 | Critical | REST/SOAP operation, HTTP verb where applicable, authentication setting and roles; a role list does not replace authentication |
| OSSEC-103 | Medium | Public entity identity, read-only flag and parsed roles with write permissions |
| OSSEC-104 | High, tentative | Secret-like site-property name and presence of a non-placeholder default; secret value is redacted |
| OSSEC-105 | High for credentials; medium for personal data, tentative | Sensitive attribute name/type and encryption flag |
| OSSEC-106 | Critical | Advanced SQL query identity and parameters marked for inline expansion |
| OSSEC-107 | Medium | Consumed API identity and plain-HTTP base URL |
| OSSEC-108 | High | Public entity plus explicit create/update/delete permission for Anonymous, Everyone or All roles |
| OSSEC-109 | High, tentative | Public entity, explicit anonymous read permission and attribute names matching credential/personal-data patterns |
| OSSEC-110 | High, tentative | Provider-shaped credential default value, matched pattern family and one-way fingerprint; value is redacted |

## Partial-export and version diagnostics

The parser records the declared JSON format version and warnings for modules with missing names or no recognized security collections. It also reports malformed top-level module collections, non-object module entries, malformed recognized security collections, and non-object entries inside those collections. These conditions are retained as export diagnostics rather than silently discarded. In addition, every module persists `coverage_status`, `coverage_limitations`, `collection_coverage` and `construct_counts`. The collection ledger distinguishes `complete` (including an explicitly supplied empty array), `not_provided`, `malformed` and `partial` (non-object entries), and records the source key, valid item count and invalid-entry count. Required missing collections make the module and application partial; zero-count collections are only considered analysed when explicitly present. Where analyzable module content remains, the API marks incomplete applications as `partial`, rather than `analyzed`. A malformed export with no analyzable model elements is rejected with its parser diagnostics; a declared unsupported format version returns an explicit 400 response. Neither condition is treated as a clean scan.

Diagnostic identifiers currently emitted include `modules_collection_missing`, `modules_collection_malformed`, `module_at_index_N_is_not_an_object`, `module_at_index_N_missing_name`, `module_NAME_has_no_recognized_security_collections`, `module_NAME_collection_KEY_is_malformed`, and `module_NAME_collection_KEY_contains_non_object_entries`. The index/name/key components identify the affected export element; diagnostics do not include property values or secret contents.

## Secret handling

- Site-property values are used only during analysis; the model summary records `has_default_value`, never the value.
- Consumed endpoint URLs are normalized before output: user-info, query parameters and fragments are removed so credentials cannot leak through model summaries or findings.
- OSSEC-110 uses provider-specific secret patterns for neutral property names and stores only the pattern family plus a one-way fingerprint.
- Scalar role names and inline SQL parameter names are accepted alongside list/object forms; enabled-name maps preserve only explicitly enabled parameters.
- Empty, numeric, boolean, common placeholder and environment/vault-reference defaults are not reported as embedded credentials.
- Sensitive attribute names are heuristic indicators and remain tentative; the analyzer skips attributes explicitly marked encrypted.
- Findings include matched names/categories and configuration evidence, not secret values.

## Explicit gaps

- Native OML parsing and a verified mapping from actual Service Studio releases to the normalized JSON contract.
- Full module-role inheritance and effective permission resolution across all entity permission representations.
- Consumed SOAP endpoints are checked for plain HTTP, but WSDL policy, certificate pinning and environment-specific URL overrides are not interpreted.
- Screen widget trees, client/server action flows, data-action authorization and per-record access checks.
- REST/SOAP request schema validation, WSDL security policy and method-level business authorization.
- SQL AST parsing, dynamic SQL string data-flow and aggregate/query access-path analysis.
- Sanitized real exports from each supported OutSystems release. The synthetic v1/v1.0 fixtures validate SecGuard's contract only.
