# SecGuard editor integration (experimental)

## Run locally

Install SecGuard's Python dependencies in the workspace environment, then launch:

```bash
python -m backend.repository ide .
```

The command speaks Language Server Protocol (LSP) over standard input/output. Configure an editor's generic LSP client to launch this command with the repository root as its working directory. The adapter name and diagnostics identify it as **experimental**.

## Current capabilities

- Runs a local offline repository scan on editor initialization, file save and watched-file change notifications.
- Publishes diagnostics grouped by source file with LSP severity, rule code, message, source range, finding ID and remediation link.
- Rejects locations outside the workspace root.
- Displays configured gate context and scan metrics as informational objective status. It does not claim a PR gate passed: that decision requires CI's trusted target-branch baseline.

## Data and authentication

The prototype uses the local filesystem and stdio only. It does not upload code, findings or telemetry, and does not call the SecGuard service or external package/advisory registries. No remote authentication is needed. Offline scanning may report reduced coverage; the editor message shows the scan result and the full scan report remains available through the normal CLI.

## Limitations and support status

This is a thin proof of concept, not a supported VS Code or JetBrains extension. It currently provides push diagnostics only; code actions, incremental analysis, cancellation/debounce, remote portfolio data, marketplace packaging and formal editor compatibility testing are not implemented. The normal `scan`, `review`, `gate` and Mendix commands remain usable without the IDE adapter.

See [ADR-003](architecture/ADR-003-editor-integration-lsp.md) for the architecture comparison, data minimisation requirements, promotion criteria and removal/exit plan.
