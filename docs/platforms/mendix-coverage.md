# Mendix coverage audit (Phase 1 baseline)

> This page replaces the original issue #98 audit snapshot. The current, maintained implementation matrix is [Mendix security analysis coverage](../mendix-security-coverage.md). Keep this page as a short audit entry point; do not use the historical baseline below to describe current parser capabilities.

## Current implementation

SecGuard consumes JSON produced by Mendix `mx dump-mpr`. The repository workflow discovers `.mpr` projects, resolves the project version, selects the matching MxBuild distribution, runs the export with a bounded timeout, parses the resulting JSON, and preserves per-project failure/partial states. A successful MxBuild invocation is not by itself a completed security analysis.

The current parser/analyzer represents:

- Modules and module roles.
- Entities, attributes, generalization, associations and entity access rules, including CRUD permissions, member rights and XPath constraints.
- Pages and their explicit module-role allow-lists.
- Microflows, allowed module roles, entity-access settings and security-sensitive object activities.
- Nanoflow action inventories, with an explicit client-side authorization boundary.
- Java-action call references, without claiming to inspect Java source.
- A complete `$Type` inventory from the raw export, plus per-area coverage states. Inventory-only or partially normalized areas now add explicit repository-scan limitations; they cannot silently appear as complete model coverage.
- Repository source and dependency scanning alongside the MPR model: Java/JavaScript source, dependency manifests and CycloneDX vendor libraries.
- MxBuild tool/version/timeout/build/export diagnostics.

Current rule families include MXSEC-101, MXSEC-102, MXSEC-106, MXSEC-201, MXSEC-202, MXSEC-203 and MXSEC-401. Refer to the maintained matrix for rule evidence, severity, confidence and limitations.

## Version compatibility: evidence versus support

The repository has unit tests for MxBuild version-output parsing (including 10.24.1 and 11.0.0-shaped outputs), and synthetic parser tests that resemble `dump-mpr` model structures. These tests demonstrate adapter behavior and the parser's expected structural contract; they do **not** establish that a complete model export from those Studio Pro releases is compatible.

The exporter workflow supports Mendix Studio Pro 10.0.0 and later; versions below 10.0.0 are rejected. The action selects the matching versioned MxBuild distribution and reports unavailable tooling or export failures explicitly. This support floor does not imply that every later release has been schema-validated. The current documented status is:

| Evidence | What it proves | What it does not prove |
| --- | --- | --- |
| MxBuild version-output unit tests | Recognized version-string shapes and configured allow-list behavior | Model schema compatibility |
| Synthetic `dump-mpr`-shaped fixtures | Behavior for the explicitly represented model structures | Compatibility with a Studio Pro release |
| Pinned public Mendix application repositories, exact MPR blob SHA and CI MxBuild exports | The named repository revision exports and parses with the exact MxBuild version recorded in CI | Full semantic coverage of every model area |
| Sanitized release-tagged model fixtures | Not required when a public/authorized repository can be checked out at an immutable ref and its MPR blob is pinned | Private repositories still need an authorized checkout or sanitized export |

Do not list a Studio Pro release as validated until a real repository revision or sanitized export is pinned with its MPR blob SHA, exact Studio Pro and MxBuild versions, provenance, and passing parser compatibility tests.

## Required Phase 1 evidence

Issue [#293](https://github.com/FABRICADO08/secguard/issues/293) remains open until the repository contains, at minimum:

1. A pinned real Mendix repository revision with an `.mpr` blob SHA and an MxBuild export from Studio Pro 10.24.x.
2. A second pinned real application repository revision from another explicitly supported Studio Pro release.
3. Exact Studio Pro and MxBuild versions and export command/tool provenance for each probe.
4. Compatibility tests covering entity access, module roles, pages, microflows, nanoflows and Java-action call metadata.
5. A complete typed-element inventory and per-area coverage status for every real export.
6. Explicit partial/unsupported diagnostics for changed or unanalysed structures; no unsupported or partially analysed model may be presented as fully covered.

Sanitization must preserve model structure and security semantics, including role references, permission flags, activity types and IDs, while removing project-identifying values, credentials, endpoint secrets and personal data. Never commit production secrets.

## Semantic boundaries

- Entity access rules are evaluated as explicitly exported; the scanner does not assume ordinary access-rule inheritance through generalizations.
- Application user-role to module-role membership is not fully resolved by the normalized export.
- Page visibility without an explicit module-role allow-list is not automatically called public.
- Nanoflow mutations are client-side inventory and are not treated as proof of server-side entity-access bypass.
- Java-action call sites are review boundaries; Java source and its internal authorization checks are not available from `dump-mpr` JSON.
- Static model analysis cannot prove authorization inside arbitrary expressions, called flows or runtime code.

For implementation details and the complete coverage matrix, see [../mendix-security-coverage.md](../mendix-security-coverage.md).


## Whole-application coverage status

The Mendix repository scan has two distinct layers: MPR model analysis and first-party repository analysis. The repository layer scans supported Java and JavaScript source, manifests, lockfiles, infrastructure/workflow configuration and imported dependency metadata. The MPR layer inventories all typed model nodes and reports each model area as `analysed`, `partial`, `inventory_only` or `not_present`. Any `partial` or `inventory_only` area adds a coverage limitation and makes the overall repository scan partial.

The current real `FABRICADO08/Mendix-App` main revision (`ea7143b8424269252e9b5614b54c07fde5570978`, MPR blob `998d5b6af04d95640494a9ff771b3d0abfda275f)) was exported with Studio Pro/MxBuild 11.16.0. CI evidence records 12 modules, 75 entities, 52 pages, 126 microflows, 11 Java-action call sites, 186 Mendix findings and zero nanoflows. A historical MPR revision was also exported with Studio Pro/MxBuild 10.24.1.74050.

That real project also contains security-relevant model areas not yet semantically analysed: 57 JavaScript-action definitions, 12 Java-action definitions, 197 custom widgets, published OData and SOAP services, import/export mappings, constants, project security/settings and page widget/client-action trees. These are inventoried, not treated as analysed. Microflow action types, validation rules, indexes and enumeration semantics also have known gaps. The model scan is therefore explicitly partial even when MxBuild export and supported rules complete successfully.

The same 11.16.0 repository run analysed 188 source files (8,007 JavaScript lines and 2,210 Java lines), skipped zero source files, discovered 20 dependencies across npm and Maven, and emitted 24 repository-level findings in addition to the 186 Mendix model findings. Mendix JavaScript-action `dependencies.json` and the `vendorlib/vendorlib-sbom.json` CycloneDX file are now dependency inputs. These figures are a baseline from the pinned run; later rule/parser changes are revalidated by CI.
