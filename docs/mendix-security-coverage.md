# Mendix security analysis coverage

This matrix describes implemented parser and scanner behavior. It is intentionally conservative: a model element is only reported as analysed when the exported data is present and successfully parsed.

## Repository export pipeline

| Stage | Implemented behavior | Reported state |
| --- | --- | --- |
| Discover projects | Find repository `.mpr` files; skip vendored, deployment and release directories | Project path |
| Resolve Mendix version | Read `_ProductVersion` from the project metadata, or accept the configured action input | `unsupported_version` when unavailable or outside the exporter's tested minimum |
| Obtain MxBuild | Download the versioned Mendix MxBuild distribution with bounded network timeouts | `tool_unavailable` on download failure |
| Export model | Run `mx dump-mpr` with a 300-second execution limit | `analysis_completed`, `build_timeout`, or `build_failed` |
| Parse export | Parse the per-project JSON export and run normalized model checks | `analysis_completed` or `invalid_export` |
| Incomplete coverage | Preserve each project's status and mark the repository scan partial | `analysis_partial` or the specific failure state |

The action writes per-project JSON Lines diagnostics and the scanner includes them in each project's `mxbuild` report object. Diagnostic status values are allow-listed and string fields are length-bounded. Export command stderr is not copied into the report because third-party tooling may print sensitive project or environment data. After the report and artifacts are produced, the action removes extracted MxBuild distributions and intermediate model exports while retaining the final report, SARIF and SBOM outputs.

## Model analysis coverage

| Model area | Current implementation | Known limitation |
| --- | --- | --- |
| Modules and module roles | Parse modules and module roles from dump-mpr JSON | Application-role inheritance and effective role mapping are not fully resolved |
| Entities and attributes | Parse entity identity, generalization, attributes and metadata | Mendix access rules are explicitly not inherited from generalizations; each entity must be evaluated against its own rules |
| Entity access | Parse CRUD, member access, role references and XPath restrictions; aggregate additive rules into an entity/module-role access matrix; run MXSEC-101, MXSEC-102 and MXSEC-106 | Application user-role to module-role mapping is not represented in the current normalized export; System.User platform-enforced access is a special case |
| Associations | Parse association endpoints and delete behavior; run MXSEC-401 | Version-specific and unresolved references need broader fixtures |
| Microflows | Parse identity, module, allowed module roles, entity-access setting and object activities; MXSEC-201 flags bypass without role allow-list; MXSEC-202 flags role-restricted bypass with create/change/delete/commit activities | Static model data cannot prove that object-level authorization is enforced inside expressions or called flows |
| Pages | Parse page identity, module and allowed module roles; report `module_role_restricted` versus `no_explicit_module_role_allow_list` | An absent allow-list is not labelled public because navigation and app-level security may still restrict access; no page finding is emitted without stronger evidence |
| Nanoflows | Parse nanoflow identity and bounded action-activity inventory; summarize create/change/delete/commit and Java-action calls | Client-side operations do not establish server-side authorization; inventory is informational and does not assert server entity-access bypass |
| Java actions | Extract Java-action call references; MXSEC-203 flags calls from role-restricted microflows that disable entity access | Java action definitions are inventoried; implementation source is analysed by the repository source scanner, but call-site authorization semantics are not fully resolved |
| JavaScript actions | Inventory action definitions and call metadata; scan checked-in JavaScript source separately | Full model metadata and action-to-source resolution are not yet normalized |
| Custom widgets and page client actions | Inventory widget, property, visibility and client-action types; scan supported JavaScript/TypeScript source in the repository and bounded text members inside `.mpk` ZIP archives | Widget configuration, event wiring and client-side data flows are not yet semantically analysed; unsupported or oversized archive members create explicit limitations |
| Published OData / SOAP services | Inventory service and operation model types | Endpoint exposure, authentication, entity-set role policies and operation-level authorization are not yet analysed |
| Import/export mappings | Inventory mapping and mapping-element types | Field-level data exposure, transformation and import validation are not yet analysed |
| Constants and project settings | Inventory constants, security settings, certificate and runtime configuration types | Secret-like values, password policies, certificate trust and environment overrides are not yet analysed |
| Domain model validation | Parse entities, attributes, associations and access rules | Validation rules, indexes, enumeration semantics and some member constraints remain partial |
| Microflow actions | Normalize supported create/change/delete/commit/retrieve/call actions and security-sensitive call references | Other action types (including file/document import/export and UI-related actions) remain inventory-only until mapped |
| MxBuild | Versioned export workflow, timeout, failure and unavailable-tool diagnostics | Export success is distinct from semantic model coverage; partial model areas must remain visible |

## Rule catalogue

| Rule | Severity | Evidence scope |
| --- | --- | --- |
| MXSEC-101 | High / context-adjusted | Broad entity write/delete permissions and available XPath restrictions |
| MXSEC-102 | High | Sensitive entity without explicit access rules |
| MXSEC-106 | High | Sensitive attributes exposed by member-level access |
| MXSEC-201 | High | Server microflow identity, entity-access setting and module-role allow-list |
| MXSEC-202 | High | Role-restricted microflow identity, entity-access bypass and concrete mutating activity IDs/types |
| MXSEC-203 | Medium | Java action qualified names and call-site activity IDs inside a role-restricted microflow that disables entity access |
| MXSEC-401 | Medium | Association cascading-delete behavior |

## Supported versions and confidence

| Real application evidence | Studio Pro/MxBuild | Repository/MPR provenance | Export status |
| --- | --- | --- | --- |
| `FABRICADO08/Personal-Finance-Tracker-Budget-Planner` pinned revision | 10.0.0.9976 | `1db2d86f88a59fb37d6596ecf17a9e95a19a1342`; MPR blob `58fe311e56298ef3f0e4f2a911883e96cd691877` | `analysis_completed`; model-area coverage remains partial |
| `FABRICADO08/Mendix-App` historical revision | 10.24.1.74050 | Pinned commit and MPR blob SHA in the compatibility workflow | `analysis_completed`; model-area coverage remains partial |
| `FABRICADO08/Mendix-App` current main revision | 11.16.0 | `ea7143b8424269252e9b5614b54c07fde5570978`; MPR blob `998d5b6af04d95640494a9ff771b3d0abfda275f` | `analysis_completed`; model-area coverage remains partial |
| Below 10.0.0 | Rejected before export | No parser run | `unsupported_version` |
| 10.0.0 and later | Select the matching versioned MxBuild distribution and run `mx dump-mpr` with a bounded timeout | Real repository exports currently validate 10.24.1.74050 and 11.16.0; other releases require their own compatibility evidence | Export path enabled; per-release schema compatibility remains unverified |


The repository action supports Mendix Studio Pro 10.0.0 and later: it reads the version stored in each `.mpr` file and selects the matching versioned MxBuild distribution without imposing a 10.4 minor-version floor. This is the product support floor, not a claim that every release has been validated. A missing MxBuild distribution, failed export or parser incompatibility is reported as an explicit incomplete/failed state; it must never be represented as a clean scan.

Mendix documents that ordinary entity access rules are not inherited from generalizations. The scanner therefore reports each entity's explicit access rules and does not copy parent permissions to specializations. System.User is a documented exception: platform-enforced User-management access applies to specializations. Application user-role to module-role assignments are not currently exposed in the normalized model, so the scanner reports module-role access without claiming to resolve application-level role membership.

The real repository workflow checks out immutable revisions, verifies the MPR blob SHA, selects the matching MxBuild distribution, exports and scans the model, then retains only non-sensitive evidence. Raw MPR exports are not retained. The typed-element inventory and per-area coverage status are included in the evidence. Export success proves that MxBuild could export the project; it does not prove that every model element has a security rule. Any `partial` or `inventory_only` area adds a scan limitation, and the overall scan remains partial until the missing semantics are implemented and tested.

## Required follow-up coverage

- Add sanitized version-tagged exports and assert parser compatibility.
- Resolve inherited entity access and module-role relationships using authoritative export semantics.
- Add positive and negative fixtures for page visibility, nanoflows and Java-action metadata boundaries.
- Add version-tagged Studio Pro exports and validate compatibility against each supported MxBuild release.
- Add supported Java-action metadata fixtures and establish a source-analysis boundary.


## Current whole-application scan boundaries

For the pinned `FABRICADO08/Mendix-App` main revision, the MPR inventory includes domain-model access and validation metadata, 126 microflows, 52 pages and their widget/client-action structures, Java and JavaScript actions, custom widgets, OData/SOAP publishing, import/export mappings, constants, security and runtime settings, menus and navigation. The repository scanner separately analyses checked-in Java and JavaScript source, inspects supported source/configuration files inside custom-widget `.mpk` ZIP archives without extracting them, and imports dependencies from Mendix JavaScript-action manifests, MPK package manifests and the vendor-library CycloneDX SBOM. Unsupported package-manager manifests inside MPK archives, malformed archives, encrypted or symlink entries, unsafe paths, oversized members and compression-ratio violations are surfaced as explicit partial-coverage limitations.

The model report intentionally marks pages/client actions, Java/JavaScript action metadata, custom widgets, published services, mappings, constants, security settings and project settings as `inventory_only` or `partial` until semantic security analysis is implemented. This is not a clean/full model-coverage claim. See the per-project `model_area_coverage` and repository `scan.limitations` fields for the exact gaps on each scan.
