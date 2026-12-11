# Rule catalogue

## Source of truth

The authoritative, complete rule catalogue is the live API endpoint:

~~~http
GET /api/rules
~~~

It returns the rules currently registered by the generic rule engine and the Mendix, OutSystems and repository catalogues. Each record exposes:

| Field | Meaning |
| --- | --- |
| `id` | Stable rule identifier used in findings, exports and integrations |
| `title` | Short finding title |
| `platform` | Generic, Mendix, OutSystems or Repository |
| `severity` | Default severity, or `varies` where severity is determined from finding evidence |
| `category` | Security or quality category |
| `confidence` | Default confidence, or `varies` where confidence depends on reachability/evidence |
| `description` | Risk rationale and what the rule evaluates |
| `evidence` | Evidence shape expected on an emitted finding |
| `recommendation` | Remediation guidance |
| `cwe`, `owasp` | Weakness and OWASP mappings where applicable |

The API is generated from the same registries used by the analyzers. Do not maintain a second hand-edited list of rule IDs: query `/api/rules` when building dashboards or validating a rule release. The API response is also exercised by `tests/test_app_api.py`, which requires complete metadata and unique IDs.

See the [generic rule coverage inventory](security/generic-rule-coverage.md) for the audited ID list and prioritised gaps. Advisory source precedence, freshness and outage behavior are documented in [advisory intelligence](security/advisory-intelligence.md).

## Registered rule families

| Platform | Identifier family | Coverage |
| --- | --- | --- |
| Generic web application | Registered by `backend/rules/generic/` and returned by `default_rules()` | Discovery, authentication, authorization, configuration (including shared-cache session responses), content security, transport, information disclosure and dependency signals |
| Mendix | `MXSEC-101`, `MXSEC-102`, `MXSEC-106`, `MXSEC-401` | Entity access, sensitive entities/attributes and association delete behaviour |
| OutSystems | `OSSEC-101`–`OSSEC-110` | Screen and REST/SOAP access, public and anonymous entity permissions, site-property secrets, sensitive attributes, inline SQL parameters and consumed API transport. See the [OutSystems security coverage matrix](outsystems-security-coverage.md) for evidence requirements and explicit analysis gaps. |
| Repository dependencies and supply chain | `REPO-DEP-*`, `REPO-SUP-*` | Vulnerabilities, deprecation, maintenance, version lag, maintainers, typosquatting and package adoption |
| Repository licensing | `REPO-LIC-001`–`REPO-LIC-006` | Missing/unknown, weak/strong/network copyleft, non-commercial and dual-licence risks |
| Repository source security | `REPO-SEC-001`–`REPO-SEC-011` | SQL/OS/code/template injection, unsafe deserialization, SSRF, secrets in source/history, TLS validation and debug mode |
| Repository infrastructure | `REPO-IAC-001`–`REPO-IAC-018` | Docker, Kubernetes, Terraform, Azure Bicep and GitHub Actions configuration |
| Repository maintainability | `REPO-MNT-001`–`REPO-MNT-011`, `REPO-MNT-013` | Complexity, size, dead/duplicate code, documentation and API specification quality |

Identifier ranges are families, not a promise that every numeric value is allocated. The API is authoritative for the exact active IDs and metadata.

## Adding or changing a rule

- Keep the ID stable once it has been emitted to a customer or stored in a finding.
- Add or update metadata in the same registry used by the analyzer.
- Include severity/confidence semantics, a clear rationale, evidence description, remediation and CWE/OWASP mappings where applicable.
- Add positive and negative fixtures, including suppression and malformed-input cases where relevant.
- Verify the rule appears exactly once in `GET /api/rules` and that emitted findings use the same ID.
- Update the [testing matrix](testing-matrix.md) and the platform/repository guide when support changes.
