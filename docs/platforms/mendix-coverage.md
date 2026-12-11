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
- MxBuild tool/version/timeout/build/export diagnostics.

Current rule families include MXSEC-101, MXSEC-102, MXSEC-106, MXSEC-201, MXSEC-202, MXSEC-203 and MXSEC-401. Refer to the maintained matrix for rule evidence, severity, confidence and limitations.

## Version compatibility: evidence versus support

The repository has unit tests for MxBuild version-output parsing (including 10.24.1 and 11.0.0-shaped outputs), and synthetic parser tests that resemble `dump-mpr` model structures. These tests demonstrate adapter behavior and the parser's expected structural contract; they do **not** establish that a complete model export from those Studio Pro releases is compatible.

The exporter workflow currently has a minimum-version gate of Mendix 10.4. This is an execution requirement, not a claim that every later release has been validated. The current documented status is:

| Evidence | What it proves | What it does not prove |
| --- | --- | --- |
| MxBuild version-output unit tests | Recognized version-string shapes and configured allow-list behavior | Model schema compatibility |
| Synthetic `dump-mpr`-shaped fixtures | Behavior for the explicitly represented model structures | Compatibility with a Studio Pro release |
| Sanitized, release-tagged real exports | Not yet present in the repository | Until supplied and tested, no per-release compatibility claim is made |

Do not list a Studio Pro release as validated until its sanitized real export is checked into the fixture suite with exact Studio Pro version, exact MxBuild version, provenance, and passing parser compatibility tests.

## Required Phase 1 evidence

Issue [#293](https://github.com/FABRICADO08/secguard/issues/293) remains open until the repository contains, at minimum:

1. A sanitized real `mx dump-mpr` JSON export from Studio Pro 10.24.x.
2. A second sanitized real export from another explicitly supported Studio Pro release.
3. Exact Studio Pro and MxBuild versions and export command/tool provenance for each fixture.
4. Compatibility tests covering entity access, module roles, pages, microflows, nanoflows and Java-action call metadata.
5. Explicit partial/unsupported diagnostics for changed or unknown structures; no unsupported export may be reported as a clean analysis.

Sanitization must preserve model structure and security semantics, including role references, permission flags, activity types and IDs, while removing project-identifying values, credentials, endpoint secrets and personal data. Never commit production secrets.

## Semantic boundaries

- Entity access rules are evaluated as explicitly exported; the scanner does not assume ordinary access-rule inheritance through generalizations.
- Application user-role to module-role membership is not fully resolved by the normalized export.
- Page visibility without an explicit module-role allow-list is not automatically called public.
- Nanoflow mutations are client-side inventory and are not treated as proof of server-side entity-access bypass.
- Java-action call sites are review boundaries; Java source and its internal authorization checks are not available from `dump-mpr` JSON.
- Static model analysis cannot prove authorization inside arbitrary expressions, called flows or runtime code.

For implementation details and the complete coverage matrix, see [../mendix-security-coverage.md](../mendix-security-coverage.md).
