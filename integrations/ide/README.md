# Experimental IDE integration

SecGuard provides a small, editor-neutral Language Server Protocol (LSP) adapter. It is experimental and does not replace the normal CLI, GitHub Action or SecGuard web application.

## Launch

Configure an LSP-capable editor to start this local process over stdio:

    {
      "command": "python",
      "args": ["-m", "backend.repository", "lsp", "--root", "/absolute/path/to/repository"],
      "transport": "stdio"
    }

Use the Python environment in which SecGuard is installed. The server also accepts the workspace root supplied by the editor's initialize request. It publishes diagnostics after initialization and after document saves or workspace file-change notifications.

## Diagnostics contract

The versioned editor-findings.v1 contract is documented in docs/schemas/editor-findings.v1.schema.json. Diagnostics include source ranges, severity, rule IDs, concise messages, optional remediation links and owner labels. The adapter only publishes diagnostics for paths inside the opened workspace.

The status message includes scan metrics and the configured gate threshold. It explicitly reports that pull-request pass/fail requires a trusted target-branch baseline and is evaluated by CI.

## Authentication, privacy and cache

The current adapter is local-only. It runs the scanner in offline mode, does not upload reports, does not send source contents to a remote endpoint and does not require or read a GitHub token. It does not persist a cache; only previously published URIs are held in memory to clear stale diagnostics. See docs/architecture/adr-012-editor-integration.md for the decision, future remote-auth requirements and exit plan.

## Experimental support boundary

This phase supplies a generic LSP server, not a VS Code, JetBrains or Visual Studio extension. Editor-specific launch configuration varies by client. Core SecGuard scanning remains fully usable without this process:

    python -m backend.repository scan .
