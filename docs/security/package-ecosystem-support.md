# Repository package ecosystem support matrix

This page describes parser behaviour that is implemented in SecGuard's repository scanner. A manifest being recognised does not imply that every dependency declaration in that ecosystem is resolved. Reports retain source paths and line evidence, and unresolved or unsupported declarations must remain visible as coverage limitations.

## Current parser support

| Ecosystem | Declaration files | Resolution files | Reachability capability | Current behaviour and boundaries |
| --- | --- | --- | --- | --- |
| Python / PyPI | `requirements*.txt`, `pyproject.toml` | `poetry.lock`, `Pipfile.lock` | Python AST `import` / `from` statements, with maintained distribution-to-module aliases; evidence includes file, line and symbol. | PEP 621, Poetry and requirements declarations; lockfile versions are preferred when uniquely resolved. A standalone `Pipfile` is not yet parsed. |
| JavaScript / npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` | Static JavaScript/TypeScript `import`, `from`, `require()` and `import()` references, including scoped package names. `@types/*` remains unknown. | Runtime, optional, peer and development declarations; npm lockfile package trees supply transitive versions. pnpm, Yarn, Bun and Deno formats are not yet parsed. |
| .NET / NuGet | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `packages.config` | `packages.lock.json` | C# namespace imports using explicit package-to-namespace mappings; ambiguous or unmapped packages remain unknown. | PackageReference, central PackageVersion definitions, legacy packages.config and resolved lock entries. |
| Java / Maven | `pom.xml` | Maven dependency metadata | JVM import statements using explicit Maven-coordinate mappings; ambiguous or unmapped packages remain unknown. | Dependency coordinates, basic project properties and test scope. Only declared direct dependencies are scanned; the missing transitive graph is an explicit coverage gap. Parent/BOM inheritance and full Maven effective-model evaluation are not performed. |
| Java / Gradle | `build.gradle`, `build.gradle.kts`, `gradle/libs.versions.toml` | `gradle.lockfile` | JVM import statements using the same Maven-coordinate mappings as Java/Maven. | String/map declarations, version-catalog aliases/bundles and lockfile coordinates. Arbitrary Gradle script evaluation is intentionally not performed; unresolved version-catalog aliases are reported as coverage gaps. |
| Go | `go.mod` | — | Static Go import paths; module-prefix matching records the imported package path and source line. | Module requirements and indirect markers. `go.sum` checksum entries are not independently treated as resolved packages; replace directives and malformed require declarations are reported as coverage gaps. |
| Rust / Cargo | `Cargo.toml` | `Cargo.lock` | Rust `use` paths and crate aliases; package-to-crate mapping is explicit where available. | Registry dependencies, workspace definitions and crates.io lock entries. Git, path and private-registry dependencies are excluded from public-registry advisory lookups and reported as coverage gaps. |
| PHP / Composer | `composer.json` | `composer.lock` | Unknown: PHP package-to-symbol reachability mapping is not implemented. | Direct `require` and `require-dev` declarations are linked to lockfile versions; lock-only packages are transitive. PHP platform packages are excluded; path/VCS/inline custom repositories are reported as coverage gaps. |
| Ruby / Bundler | Static `Gemfile` gem declarations | `Gemfile.lock` | Unknown: Ruby gem-to-constant reachability mapping is not implemented. | Static registry gem declarations and resolved lock entries. Git/path/source/platform declarations and `gemspec`-derived dependencies are not resolved and are reported as coverage gaps. Gemfile Ruby code is never evaluated. |
| Flutter / Dart pub | `pubspec.yaml` | `pubspec.lock` | Dart `import 'package:…'` references and package-name matching. | Hosted pub.dev dependencies and lockfile versions; SDK, path and non-pub.dev hosted dependencies are excluded from advisory lookup and reported as coverage gaps. |
| Swift Package Manager | `Package.swift` | `Package.resolved` | Swift `import` statements and explicit package/module mappings; ambiguous mappings remain unknown. | Git package declarations and resolved pins. Branch/revision-only declarations are retained as unresolved dependencies; unsupported path/dynamic package declarations are reported as coverage gaps. |
| CocoaPods | `Podfile` | `Podfile.lock` | Swift module imports and Objective-C `#import` / `@import` statements with explicit pod mappings. | Static pod declarations and resolved pod versions; subspecs are folded into their parent pod. Git/path/podspec dependencies are reported as coverage gaps and are not sent to the public registry. |

## Reachability result semantics

Reachability is static import evidence, not a runtime call graph. The scanner reports one of four states per dependency:

- `imported`: a supported first-party source file contains a matching import/reference. Evidence records the relative file path, line and imported symbol.
- `not-imported`: a direct dependency has no matching static import in the supported source files.
- `transitive`: a transitive dependency has no matching static import in first-party source.
- `unknown`: the ecosystem/package mapping is unsupported or ambiguous, the dependency is tooling-only, or static imports are not a reliable signal (for example TypeScript declaration packages).

`not-imported` and `transitive` do not prove that code is unreachable: frameworks, reflection, plugin discovery, generated code and another dependency can load a package indirectly. Every evidence object includes this limitation and a machine-readable `unknown_reason` when the state is `unknown`. Reachability must not be used to suppress an advisory or claim runtime exploitability without additional evidence.

## Coverage and failure semantics

- Malformed supported JSON, TOML and XML manifests are recorded as limitations rather than silently accepted as an empty dependency set.
- Unknown package-manager manifests are reported as unsupported coverage; they must not make an otherwise unsupported repository look clean.
- Unresolved version ranges remain unresolved unless a lockfile or supported registry resolution supplies a version.
- Static Bundler declarations are parsed without executing Ruby. Git/path/source/platform declarations and gemspec-derived dependencies are explicit coverage gaps.
- Repository discovery is bounded by a 50,000-file limit, 40-directory depth limit and 10 MiB per-manifest limit. Exceeding a hard traversal/input limit fails the scan.
- Explicit `--exclude-path` values (or the action's comma-separated `exclude-paths` input) exclude only the named repository-relative directories from dependency inventory and unsupported-manifest coverage. Exclusions are opt-in, are recorded in workflow configuration, and do not prevent scanning a nested project when that project is selected as the scan root.
- Advisory lookups are retried for transient HTTP failures. If advisory coverage cannot be completed for versioned dependencies, the scan outcome is partial.

## Validation strategy

The parser suite uses deterministic offline fixtures and mocks; it does not require registry credentials or live advisory services. Each ecosystem expansion should add:
1. Valid declaration and lockfile fixtures, including resolved and unresolved versions.
2. Malformed and unsupported declaration cases that assert explicit limitations.
3. Multi-project or workspace fixtures that assert the correct manifest path and project boundary.
4. Direct/transitive and runtime/development expectations.
5. An end-to-end report assertion proving package, ecosystem, version, source evidence and advisory provenance survive ingestion.

The support matrix must be updated in the same change as parser behaviour. Do not label a format fully supported when only its lockfile or a narrow static subset is parsed.


## Recent coverage-gap hardening

- Malformed .NET project XML and central package props are now rejected into explicit dependency limitations, not treated as empty dependency results.
- Cargo Git/path/private-registry declarations and Dart SDK/path/Git/private-host declarations are surfaced as coverage limitations.
- Swift branch/revision package declarations are retained as unresolved dependencies; they are not silently dropped.
- Multi-project tests preserve Go module and Maven POM source paths.

- Malformed .NET project XML, malformed Cargo TOML, malformed Go require declarations and unresolved Gradle version-catalog aliases are covered by regression tests.

- The fixture suite now checks NuGet and Gradle direct/transitive lockfile merging, Maven parent/BOM gaps, Composer custom repositories, Swift path declarations, CocoaPods Git sources, malformed Gradle catalogs, malformed Swift resolution JSON and malformed pubspec input.

- A report-level fixture verifies that findings from each prioritised package ecosystem preserve the package name, ecosystem, resolved version and source manifest location. Maven remains explicitly partial because its transitive dependency graph is not computed.


## Mendix repository dependency inputs

Mendix JavaScript-action `dependencies.json` files are parsed as npm package declarations, preserving the manifest's direct/transitive flag and pinned version. CycloneDX JSON SBOMs (including Mendix `vendorlib/vendorlib-sbom.json`) are imported for Maven components as resolved transitive dependencies. SBOM components are not treated as direct declarations because the SBOM does not necessarily preserve declaration scope. Only Maven PURLs are currently imported from CycloneDX; other SBOM component ecosystems remain a coverage gap and must not be assumed analysed.


Mendix custom-widget `.mpk` ZIP archives are inspected without extraction. Supported package manifests and lockfiles (including `package.json` and `package-lock.json`) contribute dependency records; unsupported/unreadable archives or skipped manifest members create explicit coverage limitations.
