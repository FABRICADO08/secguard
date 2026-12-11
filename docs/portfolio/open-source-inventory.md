# Cross-system open-source inventory

The portfolio open-source inventory groups dependency records from the latest accessible scan of each supported system. A package is grouped by the normalized package identity and ecosystem; the inventory retains one usage record per affected system and source scan so versions, manifests, direct/transitive status and metadata provenance are not lost.

## System coverage

- Repository scans contribute their normalized dependency inventory from the repository report.
- Mendix and OutSystems systems remain visible in the system inventory. When a platform scan does not provide package dependency evidence, its inventory status is `not_provided`; zero listed packages is not a claim that the system is free of open-source dependencies.
- Repository scans with unsupported manifests or partial scan coverage are marked `partial`, with the unsupported-manifest count shown. They are not reported as complete inventories. The portfolio inventory-gap total counts both `partial` and `not_provided` systems.
- The current supported portfolio set is Repository, Mendix and OutSystems. Additional platforms are included only when their application summary explicitly carries repository dependency evidence.
- Only the latest scan in each system lineage contributes to the current inventory. Historical scans remain accessible through the system detail view.

## Identity and aggregation

Package identity is `(ecosystem, normalize_package(ecosystem, name))`. This folds spelling variants only where the ecosystem's naming rules permit it. The API emits a typed normalized `PortfolioComponent` with `ComponentUsage` records linking each occurrence to its stable opaque system key, scan ID, manifest, line and dependency path. Detected version and declared range are separate fields; aggregate `versions` contains only detected versions, while `declared_specs` contains manifest ranges. When the scanner does not provide a dependency path, it is explicitly `unknown`.

Each library retains its observed aliases, distinct versions, affected systems and per-system usage records. A package appearing in two systems counts as one library and two usages. A package appearing at two versions in one system retains both source usages.

## Upgrade lag

The repository scanner's freshness metadata is the source of truth. A usage is:

- **Behind** when a latest release and a complete `behind` object are available and any major, minor or patch lag count is greater than zero.
- **Current** when a latest release and a complete `behind` object are available and all three lag counts are zero.
- **Unknown** when the latest release or comparable lag metadata is unavailable.

The inventory does not infer that an unresolved version range is current. `major_behind` on a library is the maximum major-version lag across its usages; detailed major/minor/patch counts remain on each usage.

## Advisory and licence evidence

Advisory records retain their source, URL, aliases, severity, minimum fixed version and source modification time. Each usage also retains the scan's advisory lookup status and checked-at time. Missing or incomplete advisory coverage is shown as unknown/incomplete, not as no vulnerabilities.

Licence category and policy status are aggregated for navigation, while each usage retains its own SPDX value, category, provenance and policy outcome. Unknown licence evidence stays unknown and is counted on the library row even when another usage has a known licence; the most restrictive known licence category is still shown at library level.

## Filters, sorting and export

The library inventory supports package/advisory search and filters for existing risk state, system, ecosystem, severity, licence category and update status. Sorting is available by severity, affected-system count, upgrade lag and name. Selecting a system scopes the visible usage records as well as the library list.

CSV export emits one row per filtered usage, including scan ID/date, manifest path and line, installed version, direct/transitive scope, reachability, update status and lag counts, advisory source/check time, latest release, licence source/observation time and licence-policy status. It exports only systems visible to the current user and never includes secret values.
