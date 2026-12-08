# Repository analysis coverage: IaC, reachability and quality

This document is the operator-facing coverage contract for SecGuard's repository analysis. It describes what the current static checks can establish, what they deliberately do not evaluate, and where unknown coverage must remain visible. It is not a claim of full language or cloud-provider semantic analysis.

## Infrastructure-as-code and CI coverage

| Input | Rule IDs | Checks implemented | Important limitations |
| --- | --- | --- | --- |
| Dockerfile / Containerfile (including named variants) | `REPO-IAC-001`–`REPO-IAC-004` | Final-stage root user (including inherited multi-stage users); unpinned or `latest` base images; credential-like literal values in `ENV` / `ARG`; remote scripts piped to a shell; remote `ADD` without `--checksum`. | Static instruction parsing only. Build arguments, environment expansion, BuildKit frontend semantics, image provenance and actual image contents are not evaluated. Docker Compose files are not a supported input. |
| Kubernetes YAML | `REPO-IAC-005`–`REPO-IAC-007` | Privileged containers, host namespaces, `hostPath`, privilege escalation; root UID / missing `runAsNonRoot`; missing workload resource limits. Workload kinds: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob and ReplicationController. | Static YAML text checks; no Helm rendering, Kustomize overlay resolution, YAML anchor evaluation, admission-policy evaluation, custom-resource schema analysis or cluster-state inspection. |
| Terraform `*.tf` | `REPO-IAC-008`–`REPO-IAC-011` | Public storage ACL / public-access-block settings; internet-wide SSH/RDP (and all-port) ingress in AWS security groups, Azure network security rules and GCP firewall rules; publicly accessible databases; explicitly disabled encryption-at-rest attributes. | Static HCL resource-block parsing. No module expansion, variable/local evaluation, provider defaults, dynamic blocks, remote-state resolution or cloud API validation. `.tf.json` is not currently parsed. |
| GitHub Actions `.github/workflows/*.yml` / `.yaml` | `REPO-IAC-012`–`REPO-IAC-015` | Missing or `write-all` token permissions; `pull_request_target` workflows checking out untrusted PR code; untrusted GitHub event values interpolated into `run:`; third-party actions pinned to movable refs instead of commit SHAs. | Workflow text is analysed statically. Reusable workflow expansion, composite action internals, third-party action implementation, organisation policy and effective token permissions after inheritance are not resolved. |
| Azure Bicep `*.bicep` | `REPO-IAC-016`–`REPO-IAC-018` | Explicit `allowBlobPublicAccess: true`; `publicNetworkAccess: 'Enabled'`; legacy `minimumTlsVersion: '1.0'` or `'1.1'`. | Narrow property-assignment checks. Parameters, expressions, symbolic references, modules, decorators, resource API-version semantics and generated ARM templates are not evaluated. Unresolved expressions are intentionally not guessed. |

### IaC detection and result handling

- Dockerfile and Containerfile names are recognised case-insensitively, including suffixed variants.
- Terraform and Bicep scanning currently recognises `.tf` and `.bicep` files.
- Kubernetes analysis is attempted for YAML files and returns no findings unless a Kubernetes `apiVersion` and supported workload structure are present.
- GitHub Actions analysis is restricted to workflow files directly under `.github/workflows/`.
- Files under test/fixture paths are intentionally excluded from infrastructure findings.
- Every active `REPO-IAC-001`–`REPO-IAC-018` rule has a remediation recommendation in the rule catalogue. Tests verify positive and hardened/negative examples, line evidence, suppression behaviour, report ingestion and SARIF output.
- A clean result means no implemented pattern matched. It does not certify the whole infrastructure configuration or a live deployment as secure.

Unsupported IaC formats currently include Docker Compose, Terraform JSON, AWS CloudFormation, AWS CDK, Pulumi, Ansible, Azure ARM JSON, and non-GitHub CI providers. Helm and Kustomize are not rendered before Kubernetes checks. These formats must not be described as fully analysed.

## Dependency reachability

The ecosystem-by-ecosystem manifest, lockfile and reachability capability is maintained in the [package ecosystem support matrix](package-ecosystem-support.md). Reachability is based on static import evidence, not a runtime call graph.

| State | Meaning | Safe interpretation |
| --- | --- | --- |
| `imported` | A supported source file contains a matching import/reference. | Static evidence that first-party code references the package; not proof that a vulnerable function executes. |
| `not-imported` | A direct dependency has no matching supported static import. | A useful review signal only; reflection, plugins, framework discovery, generated code or indirect loading may still use it. |
| `transitive` | A transitive dependency has no matching supported first-party import. | It may still be loaded by another dependency. |
| `unknown` | The ecosystem mapping is unsupported/ambiguous or static import analysis is insufficient. | Do not infer safety or absence of use. Preserve the machine-readable `unknown_reason`. |

For an imported dependency, evidence includes the repository-relative source path, line and imported symbol. Evidence also includes the analysis method and explicit limitations. Reachability is not a reason to suppress an advisory, remove a finding, or claim exploitability without separate evidence.

## Code quality and maintainability metrics

SecGuard reports source-level quality metrics separately from the maintainability rating and the 0–100 health scores. They answer different questions and must not be presented as interchangeable scores.

### Raw code-quality metrics

| Metric | Definition |
| --- | --- |
| Files / code lines / languages | Count of recognised source files, non-comment code lines and source files by language. |
| Functions | Number of Python functions/methods recognised by the AST. Supported brace languages contribute parsed units to the maintainability rating, but are not included in the Python-only raw function/complexity counters. |
| Average / maximum cyclomatic complexity | Python-only McCabe decision count per AST function, including decision nodes, boolean branches and comprehensions. |
| Complex functions / complex-code ratio | Python-only functions whose cyclomatic complexity exceeds 10, and their share of total Python function lines. |
| Duplicated lines / duplication ratio | Repeated normalised source blocks and their share of analysed code lines. |
| Docstring coverage | Documented Python classes/functions divided by documentable Python classes/functions. A missing denominator is reported as `null`, not 100%. |
| Type-annotation coverage | Annotated Python function parameters/returns divided by annotatable parameters/returns. A missing denominator is `null`. |
| README / API specification | Presence of a README and detected API specification files; a web API without a detected specification is a separate signal. |
| Technical debt minutes | A deterministic, rule-ID-based remediation-effort estimate. It is a relative prioritisation heuristic, not a delivery-time promise. |

Python receives AST-based checks for complexity, unused names, unreachable statements, docstrings and annotations. JavaScript, TypeScript, Java, Kotlin, Go, Ruby, PHP, C#, Scala, Swift, Rust, C and C++ contribute source-line/duplication metrics; supported brace languages also contribute parsed function/method units to the maintainability rating. The raw Python function and cyclomatic counters are not cross-language equivalents. These checks do not perform full compiler type analysis or whole-program dataflow.

### Maintainability rating

The maintainability rating is a 0.5–5.5 star scale. It averages the properties that can be measured; a property without sufficient evidence is omitted rather than treated as perfect or zero.

| Property | Measurement |
| --- | --- |
| `volume` — Volume | Total analysed code lines in KLOC; thresholds at 66, 246, 665 and 1,310 KLOC. |
| `duplication` — Duplication | Duplicated lines as a percentage of analysed code; thresholds at 3%, 5%, 10% and 20%. |
| `unit_size` — Unit size | Distribution of function/method lines across moderate (>15), high (>30) and very-high (>60) size bands. |
| `unit_complexity` — Unit complexity | Distribution of function/method complexity across moderate (>5), high (>10) and very-high (>25) bands. |
| `unit_interfacing` — Unit interfacing | Distribution of function/method parameter counts across >2, >4 and >6 parameter bands. |
| `module_coupling` — Module coupling | Fan-in (number of other analysed files importing a file), weighted by file lines; the current local-import graph resolves Python and JavaScript/TypeScript imports. Omitted when no local imports can be resolved. |
| `component_balance` — Component balance | Gini inequality of lines across inferred components; a single component or more than 20 components incurs a one-star adjustment. |

The four profile-based properties use the documented per-band percentage limits in `backend/repository/maintainability.py`; scalar properties use linear 5.5-to-0.5 star thresholds. The formulas and thresholds are code-owned and regression-tested. Changing them requires corresponding boundary tests and an update to this document.

### Health scores

Health scores are independent 0–100 measures:

- **Security** is 100 minus the application's risk score for repository vulnerability/typosquat signals, platform security findings, code-security findings and IaC findings.
- **Open-source health** starts at 100 and applies documented severity-weighted penalties for dependency vulnerabilities, licensing/deprecation/maintenance findings and freshness-index drift.
- **Maintainability health** starts at 100 and applies penalties for complex-code ratio, duplication ratio, docstring coverage, type-annotation coverage, missing README and missing API specification for a detected web API.
- **Overall health** is 40% security, 30% open-source and 30% maintainability, capped at security score + 20 so a critical security weakness cannot be averaged away by good code quality.
- Grades are A (90–100), B (80–89), C (70–79), D (60–69) and F (below 60). Stars are a continuous linear presentation of the same score, not a separate analysis: `round(0.5 + 4.5 × score / 100, 1)`, giving 0.5 stars at 0, 2.8 at 50 and 5.0 at 100. Grade boundaries and star endpoints/midpoint are regression-tested.

Missing coverage values remain unknown/null where the metric has no valid denominator. They are not silently converted into a perfect score. Each score now carries a `status` (`measured` or `partial`), its formula, positive evidence signals, the largest negative drivers and explicit limitations. Advisory outages, unresolved dependencies, unsupported manifests, skipped source files and missing metric denominators are surfaced alongside the numeric observed score; a numeric score with partial coverage must not be presented as a fully measured result.

Scoring is versioned as `repository-health/2`. System health is persisted with each immutable scan report, so historical scores remain tied to the commit and scan that produced them. `GET /api/applications/{application_id}/health-history` returns those snapshots in chronological order. `GET /api/repositories` includes a portfolio health summary: the mean of the latest measured system scores per dimension, with missing dimensions excluded and counted, partial coverage retained, and the overall 40/30/30 weights renormalised only when a dimension is unavailable. The portfolio overall score retains the security + 20 cap. These aggregates never turn an unavailable dimension into 100.

The scoring implementation and thresholds are in `backend/repository/health.py`; tests cover formula boundaries, incomplete coverage, explanation drivers, portfolio aggregation and scan history.

## Resource limits and failure behaviour

The repository scanner uses deterministic traversal, does not follow symlinks, and applies these limits:

| Resource | Limit | Exceeded behaviour |
| --- | ---: | --- |
| Repository files visited | 50,000 | Fail scan with a resource-limit error |
| Directory depth | 40 levels | Fail scan with a resource-limit error |
| Individual dependency manifest | 10 MiB | Fail scan with a resource-limit error |
| Individual source file for source-security analysis | 1 MiB | Skip that source file for code/secret/IaC analysis, record the relative path and count under `scan.coverage.source_security`, and mark the scan `partial` with a source-security limitation. |
| Git-history secret scan | Opt-in; 1,000 commits / 120 seconds | Record disabled or partial coverage according to the selected mode and stop within the bound |

Tests exercise file-count and directory-depth failures, oversized-source skip reporting, malformed manifests, shallow/limited/timed-out history states, and explicit unsupported coverage. A hard traversal or manifest limit is a failed scan, never a clean empty inventory.

## Test ownership

- IaC rules and their positive/negative fixtures: `tests/test_infrastructure.py`.
- Import-level and native ecosystem reachability: `tests/test_repository_scanner.py` and `tests/test_native_reachability.py`.
- Parser, traversal and resource-limit behaviour: `tests/test_repository_manifests.py` and `tests/test_code_security.py`.
- Quality and maintainability formula regressions: `tests/test_maintainability.py` and `tests/test_repository_scanner.py`.
- The [testing matrix](../testing-matrix.md) records the CI ownership of these suites.
