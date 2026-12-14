# ADR-012: Editor integration through a local Language Server Protocol adapter

- **Status:** Accepted for an experimental proof of concept
- **Date:** 2026-12-14
- **Scope:** Developer experience; no change to the core scanner contract

## Context

SecGuard needs editor diagnostics without binding the scanner to one editor or duplicating repository analysis in multiple extensions. The integration must work for a checked-out repository, expose a stable versioned findings contract, and avoid sending source code or credentials to a remote service by default.

## Options considered

| Option | Advantages | Costs and risks |
|---|---|---|
| Language Server Protocol (LSP) | Editor-neutral standard; diagnostics, source ranges and code links are native concepts; one adapter can serve multiple LSP-capable editors. | Requires a long-running stdio process, protocol framing, lifecycle handling and editor-specific launch configuration. |
| Editor-specific extensions | Rich editor UI, settings and marketplace distribution; easy to tailor workflows. | Separate extensions and release cycles for each editor; duplicated protocol and scanner integration; higher maintenance burden. |
| Remote findings API only | Centralized results and easy multi-device access. | Requires authentication, network availability, data-transfer consent and remote result lifecycle; not suitable as the default local workflow. |

## Decision

Build a thin local LSP adapter over the existing Python scanner. The core scanner remains callable independently through its existing CLI and APIs. The adapter uses LSP stdio framing and publishes push diagnostics after initialization and document-save/workspace-file-change events.

The editor-facing JSON contract is versioned as editor-findings.v1 (schema_version: "1.0"). It contains file URIs, source ranges, severity, rule identifiers, concise messages, optional remediation links, owner labels and a limited objective/policy summary.

## Authentication and data handling

- The proof of concept scans a local workspace with offline metadata mode and does not call the SecGuard upload endpoint.
- No OAuth token, GitHub token, source file contents or full scan report is sent to an editor extension or remote service.
- No authentication is required for the local stdio process because it is launched by the user's editor and communicates over the local process pipe.
- A future remote service must use explicit OAuth authorization, TLS, least-privilege scopes and a user-visible data-transfer opt-in. It must not reuse local LSP trust as remote authorization.
- Diagnostics contain finding identifiers, rule IDs, severity, source ranges, short descriptions, optional remediation URLs and owner labels. Evidence blobs and secret values are not included.
- The proof of concept has no persistent cache. It retains only the set of previously published file URIs in process memory so cleared diagnostics can be sent. A future cache must be keyed by repository revision and file content hashes, invalidated on changes, and stored outside source control.

## Objective and policy status

The adapter reports current scan metrics and the validated repository gate policy. It does not claim a local pull-request pass/fail result because that requires a trusted target-branch baseline. The GitHub Action remains authoritative for baseline comparisons and CI enforcement.

## Support and exit plan

This integration is experimental. The initial support target is generic LSP 3.x clients using stdio, local file URIs and Python environments that can run python -m backend.repository lsp. No editor-specific extension is included in this phase.

Keep the adapter only while it remains compatible with the versioned findings schema and has maintained protocol tests. If adoption or maintenance is insufficient, deprecate the lsp CLI subcommand and remove integrations/ide; do not remove or alter the core scanner, report format or GitHub Action.
