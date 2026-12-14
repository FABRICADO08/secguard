# ADR-003: Experimental editor integration through Language Server Protocol

- **Status:** Accepted for an experimental proof of concept; not a supported production integration.
- **Date:** 2026-12-14

## Context

SecGuard needs a stable editor-facing findings contract without binding its scanner or data model to one editor vendor. Findings must retain source locations, severity, rule identifiers and remediation references. Editor support must not make the core scanner dependent on an editor, remote service or editor marketplace.

## Options considered

| Approach | Advantages | Trade-offs |
|---|---|---|
| Language Server Protocol (LSP) | Open standard; editor-neutral; diagnostics, ranges and code descriptions are native concepts; one adapter can serve multiple editors. | Requires an LSP client/extension configuration; protocol lifecycle and editor-specific UX still need testing. |
| VS Code-specific extension | Fastest path to polished VS Code UX and Marketplace distribution. | Locks the first integration to VS Code; duplicates protocol and packaging work for other editors. |
| JetBrains-specific plugin | Deep JetBrains IDE integration and native UI. | Separate plugin lifecycle, SDK and maintenance burden. |
| CLI-only JSON output | Minimal implementation and easy automation. | Editors need custom glue and cannot subscribe to diagnostics consistently. |

## Decision

Implement a small stdio LSP adapter and a versioned editor-neutral diagnostics payload. Expose it through `python -m backend.repository ide [workspace]`. Keep the scanner and all existing CLI commands independently usable. The adapter runs a local offline scan on initialize, file-save and watched-file notifications, then publishes diagnostics grouped by file URI.

The interface version is `1.0`. It exposes file URI, zero-based source range, LSP severity, rule code, source, human-readable message, stable finding identifier, owner metadata and an HTTPS remediation link where available. Objective context is informational and explicitly reports that a pull-request pass/fail decision needs a trusted CI baseline.

## Authentication and data handling

- The proof of concept scans the local workspace and communicates with the editor over stdio only.
- It does not upload source files, findings, repository identifiers or telemetry to SecGuard.
- The scan uses offline mode. It does not make package-registry, advisory-service or SecGuard API calls.
- File locations are resolved and constrained to the workspace root; locations outside the workspace are discarded.
- No remote account or credential is required. The local operating-system user controls filesystem access.
- Future remote portfolio/objective features must use the existing authenticated SecGuard API, obtain explicit user consent and transmit only the minimum finding metadata required. They are out of scope for this prototype.

## Experimental support and maintenance

The adapter is marked experimental in its CLI help, server name and diagnostic source. It is not included in the production UI support matrix and has no compatibility guarantee yet.

Promotion requires: supported-editor smoke tests, protocol compatibility testing, performance measurements on large repositories, reliable cancellation/debounce, a maintained client configuration or extension, security review and a documented support owner. Reassess after two releases or six months, whichever comes first. If these criteria are not met, remove the adapter and its CLI command without changing scanner/report APIs.

## Consequences

LSP is the narrowest reusable integration boundary. The initial implementation deliberately supports push diagnostics and a limited lifecycle; it does not claim completion of code actions, remote authentication, incremental analysis or editor marketplace distribution.
