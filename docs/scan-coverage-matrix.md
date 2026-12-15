# SecGuard application scan coverage matrix

**Schema:** `secguard.coverage-matrix/1.0`  
**Status:** Baseline inventory; implementation and verification are tracked in [issue #458](https://github.com/FABRICADO08/secguard/issues/458).

This matrix is the top-level index of supported application inputs, analyzers, evidence boundaries and result handling. It is deliberately conservative: *supported input* does not mean every construct in that input is semantically understood. A scanner may only claim the analysis surfaces and constructs listed below. A successful export, parse or HTTP response is not proof of complete security analysis.

## Application and input matrix

| Application type | Accepted input / acquisition | Analysis stages and evidence | Known construct-level boundaries |
| --- | --- | --- | --- |
| Web application / URL | Authorized public HTTP(S) URL; URL targets may be grouped under a hybrid application. | URL validation and outbound-target policy; HTTP/TLS inspection; bounded crawl (up to 20 pages); links, forms, scripts, headers, cookies, redirects, robots/sitemap, endpoint and common-path discovery; script/library fingerprinting; reflection probes; generic rule packs; security findings and recommendations. | Requires reachable public endpoints and observable responses. Authenticated user journeys, private networks without approved configuration, browser-executed JavaScript state, complete API schemas, role-specific workflows and runtime data flows are not inferred. The URL API exposes `attack_surface.coverage` with the page limit, attempted/scanned counts, failed page reasons, queued pages not scanned and discovered links omitted by the page limit. Any failed page or known unscanned link makes the URL scan `partial`; query credentials are redacted from failure locations. Crawl and probe limits still mean undiscovered routes remain unknown, and authenticated user journeys are outside this analyzer's scope. The current unauthenticated crawler defaults to 20 pages; it returns at most 100 redacted omitted-link URLs while preserving the exact omitted count. |
| GitHub repository / source application | Registered GitHub repository; workflow checks out the configured default branch and recursive submodules, then runs the pinned SecGuard composite Action. | Deterministic repository traversal; supported dependency manifests/lockfiles and registry/advisory lookups; source security and secret scanning; bounded Git-history secret detection; IaC checks; maintainability metrics; Mendix project discovery/export; SARIF, CycloneDX and SPDX outputs; authenticated report ingestion. | Only formats and languages listed in the linked package, source-security and IaC matrices are analysed. Generated/vendor/build directories are intentionally excluded. Static analysis does not prove runtime reachability or full program semantics. Private submodules require workflow credentials. Unknown package managers, unresolved versions, missing metadata, shallow history, timeouts, inaccessible files and resource-limit skips must remain explicit gaps. |
| Mendix | Native `.mpr` repository project with version metadata and a matching MxBuild export, or supported `dump-mpr` JSON export. Studio Pro support floor: 10.0.0. | Project discovery and version detection; bounded MxBuild export; normalized model parser; domain entities/attributes/access rules, associations, microflows and supported action metadata; model findings; model-area inventory; repository source scan for checked-in Java/JavaScript and supported custom-widget archive members; project provenance and low-code health. | Export success is not full semantic coverage. Application-role to module-role resolution, full authorization through called flows/expressions, Java-action implementation-to-call resolution, widget/page client-action data flow, published OData/SOAP endpoint authorization, mapping-level exposure, constants/secrets, project security settings and other inventory-only areas are not fully analysed. See the model-area table and per-project coverage fields in the Mendix guide. |
| OutSystems | Customer-provided normalized JSON export; unversioned legacy format or declared formatVersion 1 / 1.0. | Parser normalizes modules, entities, attributes, entity access rules, screens, roles, exposed REST/SOAP operations, consumed APIs, site properties and queries; each module reports collection presence, valid item counts, malformed-entry counts and construct inventories; rule findings, diagnostics, provenance and low-code health. | Native `.oml` Service Studio parsing is not implemented. Arbitrary server/client actions, extensions, custom code and database-side behavior are only covered when represented in the documented export contract. A complete JSON parse does not prove runtime authorization correctness. No LifeTime connector is implemented. |
| Hybrid application | One parent application containing independent URL, GitHub repository, Mendix JSON/MPR and OutSystems JSON targets. | Each target uses its source-specific analyzer; child scan records preserve source target ID, status, provenance and history; parent status aggregates enabled target outcomes; correlation is advisory and never merges findings. | Targets are independently analysed; the parent does not create a unified semantic call graph across platforms. Repository targets upload asynchronously through the trusted workflow. Model targets require supplied JSON exports. A failed target must not erase successful sibling results. |

## Repository analyzer sub-matrices

The following specialist matrices define the exact supported files, rules, parser behavior and known boundaries. They are authoritative for their subsystem and must be updated in the same pull request as implementation changes.

| Analyzer | Matrix / specification |
| --- | --- |
| Dependency manifests, lockfiles and reachability | [Package ecosystem support](security/package-ecosystem-support.md) |
| Source-security rules and languages | [Source-security coverage](security/code-analysis-coverage.md) |
| IaC, dependency reachability and maintainability | [Repository analysis coverage](security/repository-analysis-coverage.md) |
| Mendix model export and construct coverage | [Mendix security coverage](mendix-security-coverage.md) |
| OutSystems export contract and limitations | [OutSystems Phase 4](platforms/outsystems-phase4.md) |
| Mendix MxBuild acquisition and version compatibility | [Mendix Phase 4](platforms/mendix-phase4.md) |
| URL/repository/model target lifecycle | [Hybrid application coverage](platforms/hybrid-applications.md) |
| Low-code score dimensions and comparability | [Low-code health](platforms/low-code-health.md) |

## Coverage result contract

A scan result must distinguish analysis execution from analysis completeness.

| State | Meaning | Product behavior |
| --- | --- | --- |
| `completed` | All required analysis surfaces for the declared input completed, with no required coverage gaps. | May be described as fully analysed only within the explicit matrix scope. Zero findings means no implemented rule matched; it is not a security certification. |
| `partial` | At least one required input or analysis surface was skipped, unresolved, disabled, timed out, unavailable or only inventory-level. | Show exact limitation, affected path/project/manifest/construct where available, and remediation. Do not call the result clean or fully analysed. |
| `unsupported` | The input type or required format is outside the supported analyzer contract. | Do not ingest or score as a clean scan. Explain the supported input path. |
| `failed` | Analysis could not produce a valid report because execution or a hard safety limit failed. | Preserve available diagnostics/artifacts; do not overwrite the latest successful result with a false clean state. |
| `cancelled` | The scan was cancelled or superseded before terminal analysis. | Preserve cancellation as a distinct workflow outcome. It is not a successful scan. |

For repository reports, `scan.coverage` and `scan.limitations` record coverage metrics and gaps. Dependency discovery, version resolution and advisory lookup are separate dimensions. Mendix projects include persisted per-project `coverage_status`, `coverage_limitations`, `model_area_coverage`, element inventories and construct counts. Portfolio labels distinguish project exports from semantic model coverage; a successful export is never described as a fully analysed model when inventory-only or partial areas remain. Source analysis records eligible, analysed, not-applicable and skipped file counts; unreadable inputs and archive errors are reported with bounded repository-relative path references. The dashboard exposes those counts and policy exclusions rather than presenting a source-scan result without coverage evidence. `scan.coverage.repository_traversal` records every excluded directory and symlink file with its repository-relative path and reason (`default_policy_directory`, `configured_exclusion`, `symlink_directory` or `symlink_file`), plus the number of files visited. These are explicit policy exclusions, not claims that the excluded content is safe. Git history records commit count, limits, shallow-checkout and timeout state. The composite Action enables bounded history scanning by default; an explicit opt-out is partial coverage.

## Deliberate exclusions and safety boundaries

- Symlinks are not followed; generated/vendor/dependency output directories are excluded by the repository walker (`.git`, VCS metadata, virtual environments, `node_modules`, `vendor`, `dist`, `build`, `target`, IDE/build caches and other entries in `SKIPPED_DIRECTORIES`). These are policy exclusions, not evidence that their contents are safe. The current walker also enforces a maximum of 50,000 visited files and directory depth 40; an exceeded bound raises a scan-limit failure. Individual dependency manifests are bounded to 10 MiB. These bounds are safety controls; every encountered default/configured excluded directory and symlink file is now listed in `scan.coverage.repository_traversal`.
- Encrypted or unreadable inputs, private resources without authorization, unsupported formats and unavailable external advisory services cannot be analysed. They must be explicit exclusions or failures with a reason.
- File, archive, repository depth/count, network, crawl, history and execution limits are security controls. Raising a limit requires performance and abuse testing; limits must not be silently bypassed.
- No analyzer executes repository code, Gradle/Ruby scripts, model actions, custom widgets or deployment artifacts to discover behavior.
- Static import/reachability evidence is not a runtime call graph. A missing match is not proof that a dependency is unused.
- A model export is customer-provided data. It must be sanitized and must not contain credentials or unnecessary personal data.

## Versioning and change control

This document uses the schema identifier `secguard.coverage-matrix/1.0`. Increment the matrix version when an input contract, analyzer surface, coverage state or result semantics changes incompatibly. Every analyzer PR must update this matrix, its specialist matrix, representative fixtures, tests, README and the API/report contract together.

The initial inventory identifies existing boundaries; it does **not** mean the open work in issue #458 is complete. Until each supported construct is either analysed or removed from the supported claim, the overall application coverage can remain partial.
