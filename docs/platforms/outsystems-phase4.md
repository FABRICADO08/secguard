# OutSystems platform integration and model analysis

## Supported export contract

SecGuard's OutSystems analyser accepts a JSON export normalized to the documented model contract. The export may be unversioned (legacy) or explicitly declare formatVersion: 1 or formatVersion: 1.0. Unsupported declared versions are rejected. A valid-looking file with a malformed top-level modules collection, invalid types or no analyzable model elements is not treated as a clean scan.

The parser normalizes modules, entities, attributes, entity access rules, screens, roles, exposed REST/SOAP operations, consumed APIs, site properties and queries. Field-name aliases are handled across the supported export spellings. Diagnostics record missing or malformed collections and partial modules. Each module now reports a coverage status and a collection ledger for entities, screens, exposed REST/SOAP APIs, consumed REST/SOAP APIs, site properties, queries and roles. Each collection records whether it was provided, its valid item count and malformed entry count. Missing or malformed collections mark the module and model partial; explicit empty arrays represent analysed zero-count collections. The application dashboard displays module-level status, construct counts and collection evidence. Findings retain the module, model element and relevant access/API/query evidence, plus rule-specific remediation. Secret values are not included in finding evidence.

## Current limits

SecGuard does not parse native .oml Service Studio projects. It does not claim to inspect arbitrary server actions, client actions, extensions, custom code or database-side behavior that are not represented in the supplied export contract. Export coverage should be marked partial when a module has missing security-relevant collections. A complete syntax/schema parse is not proof of runtime authorization correctness. Do not label unrepresented model areas as secure.

## Export onboarding

1. Export the application or module metadata through a customer-approved, supported export process.
2. Remove credentials, environment-specific secrets, personal data and unrelated operational data from the export before sending it to SecGuard.
3. Keep the exported JSON as a CI artifact or submit it as the model object to POST /api/outsystems/analyze, or attach it to an OutSystems target in a hybrid application.
4. Review parser diagnostics and model-area limitations before interpreting the score.
5. Retain the application/version, export timestamp, module names and source environment as provenance. Never store LifeTime service-account tokens in the export.

The application UI accepts a JSON object pasted into an OutSystems model target. The scan result is stored as a separate child application and linked to the parent target with a target ID, model name and upload timestamp. The model JSON itself is not copied into the target record.

## LifeTime API feasibility and security requirements

OutSystems LifeTime API v2 is a supported machine-to-machine API for applications, modules, environments, deployments, users, teams, roles and deployment zones. Its documented authentication uses a dedicated LifeTime service account. Service-account tokens are permissioned through LifeTime roles and teams, and API calls are audited and traceable to the service account. This provides a feasible future metadata connector.

A read-only connector should:
- use a dedicated service account rather than a human user token;
- grant only the role/team access required to list the selected applications, modules and environment metadata;
- never request deployment, user administration, team/role mutation or environment database-connection permissions;
- store the token in a server-side secret store and never return it to the browser;
- restrict outbound requests to the customer-approved LifeTime base URL, require TLS validation, apply timeouts/rate limits, and redact Authorization headers;
- record service-account identity, platform instance, application/module keys, environment, API version and retrieval timestamp as provenance;
- support customer-hosted runners/agents where LifeTime is private or network-restricted;
- avoid bulk export or scanning of every application unless the customer explicitly scopes and authorizes it.

**No LifeTime connector is implemented or enabled in this phase.** This phase documents feasibility and the required trust boundary; the implemented path is customer-provided model JSON plus source-repository scan. A connector must be added behind a feature flag after a customer-owned service account, API base URL, scope review and integration test environment exist.

## References

- https://success.outsystems.com/documentation/11/reference/outsystems_apis/lifetime_api_v2/
- https://success.outsystems.com/documentation/11/reference/outsystems_apis/lifetime_api_v2/rest_api_authentication/
- https://success.outsystems.com/documentation/11/reference/outsystems_apis/lifetime_api_v2/lifetime_api_examples/deploy_an_application_using_the_lifetime_api/
