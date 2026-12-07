# Mendix security analysis coverage

> Audit baseline for issue #98. This matrix describes what the current parser and analyzer demonstrably implement; it does not imply full Studio Pro model coverage.

## Current coverage

| Model area | Current implementation | Evidence / limitation | Next coverage work |
| --- | --- | --- | --- |
| Modules and module roles | Parsed and indexed from dump-mpr JSON; roles referenced by access rules are resolved where present | `backend/platforms/mendix/parser_*.py`; model summary currently exposes module roles separately and leaves the top-level `roles` collection empty | Validate role inheritance and module-to-application role mapping against exported fixtures |
| Entities and attributes | Entity identity, attributes, type/owner metadata and generalization are represented | `model.py`, `parser_entities.py`; coverage depends on fields present in the JSON export | Add inherited access and attribute-access fixtures |
| Entity access rules | CRUD flags, default member rights, member access, module-role references and XPath constraints are parsed | MXSEC-101/102/106; current logic focuses on explicit entity rules and does not prove effective inherited access | Resolve effective access across generalization/module structures and add role matrix tests |
| Sensitive data | Keyword-based categories for credentials, personal, identity, financial and authentication fields | MXSEC-102/106; heuristic classification can miss domain-specific names and can overmatch | Add documented confidence boundaries and semantic positive/negative fixtures |
| Associations | Association endpoints and delete behaviour are resolved | MXSEC-401; unresolved references and version-specific representations need explicit coverage | Add malformed/unresolved association and delete-behaviour fixtures |
| Microflows | Name, module, allowed roles and apply-entity-access flag are represented | MXSEC-201 now flags flows that disable entity access and have no module-role allow-list; it does not inspect every activity inside a flow | Analyze security-sensitive activities and verify explicit object-level checks |
| Pages | Name, module and allowed module roles are represented | No dedicated page exposure rule is currently registered | Add role-visibility and navigation exposure checks with false-positive controls |
| Nanoflows | Model summary currently emits an empty collection | Not currently analyzed | Inventory client-side flow structures before defining rules |
| Java actions | No Java-action model is currently exposed in the normalized summary or analyzer | No supported Java-action security rule is currently registered | Determine which Java action metadata is available in supported exports; do not infer source-level safety |
| MxBuild | Optional process adapter exists in `backend/platforms/mendix/mxbuild.py`; not yet wired into the scan pipeline | Adapter distinguishes unavailable, unsupported version, timeout and build failure; successful build is `build_succeeded`, not a completed security analysis | Wire adapter into project ingestion with a tested CLI/version matrix and guaranteed temporary-workspace cleanup |

## Export and version support

| Input | Current status | Required handling |
| --- | --- | --- |
| dump-mpr JSON object | Implemented input to `MendixModelParser` | Validate structural variants with fixtures |
| JSON with non-object root | Rejected | Return a categorized invalid-export diagnostic |
| Malformed JSON | Rejected by upload/parser boundary | Preserve a safe, actionable diagnostic |
| Partial or unreadable repository export | Repository scan is marked partial / not analysed | Never report a clean Mendix result |
| Studio Pro / dump-mpr version | No explicit supported-version registry or compatibility gate found in the current parser | Detect version metadata when present and report unknown/unsupported versions explicitly |
| Native `.mpr` build | Not implemented | MxBuild must be optional and its absence must not masquerade as a successful analysis |

The parser is currently a structural dump-mpr JSON parser. A definitive Studio Pro version range cannot be claimed until version-tagged fixtures are added and exercised in CI.

## Rule catalogue baseline

| Rule | Current scope |
| --- | --- |
| MXSEC-101 | Broad entity write/delete access, with severity informed by sensitive-data context and XPath restriction |
| MXSEC-102 | Sensitive entity without explicit access rules |
| MXSEC-106 | Sensitive attributes exposed through entity member access |
| MXSEC-201 | Server microflow disables entity access and has no module-role allow-list |
| MXSEC-401 | Association cascading-delete behaviour |

## Diagnostic contract to implement

MxBuild and export processing must distinguish at least:

- `tool_unavailable`: executable is not installed or cannot be resolved.
- `unsupported_version`: detected Studio Pro/MxBuild version is outside the tested compatibility matrix.
- `build_timeout`: execution exceeded the configured wall-clock limit.
- `build_failed`: MxBuild returned a non-zero exit code.
- `invalid_export`: output is missing, malformed or structurally invalid.
- `analysis_partial`: some projects/elements could not be analysed.
- `analysis_completed`: all discovered projects were successfully analyzed.

Only `analysis_completed` may be represented as a completed Mendix analysis. Diagnostics must include a safe project path, detected version when known, exit code when available, and a redacted bounded log excerpt. They must not include environment secrets or unrestricted process output.

## Fixture requirements

Maintain sanitized fixtures for:
- each supported Studio Pro/dump-mpr version;
- inherited entity access and module-role relationships;
- CRUD and member-level permissions, with and without XPath constraints;
- microflows that apply or bypass entity access, with role restrictions;
- pages with restricted and unrestricted visibility;
- associations with each supported delete behaviour and unresolved references;
- partial, malformed and empty exports;
- MxBuild missing, unsupported version, timeout, non-zero exit, successful build and cleanup.

This matrix is intentionally conservative. Update it only when the corresponding fixture and CI test demonstrate the behavior.
