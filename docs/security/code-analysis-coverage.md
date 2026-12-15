# Repository source-security coverage

SecGuard's repository source analyzer uses AST checks for Python and bounded line-pattern checks for the other listed languages. A rule is registered in the finding catalogue only when its implementation, severity, remediation and verification procedure are present.

## Rule coverage by language

| Language | SQL injection | Command injection | Dynamic code / template | Unsafe deserialization | SSRF | Transport/debug |
| --- | --- | --- | --- | --- | --- | --- |
| Python | 001 | 002 | 003, 010 | 004 | 009 | 007, 008 |
| JavaScript / TypeScript | 001 | 002 | 003, 010 | 004 | 009 | 007 |
| Java / Kotlin / Scala | 001, 011 (Mendix XPath) | 002 | — / 010 | 004 | 009 | 007 |
| C# | 001 | 002 | — / 010 | 004 | 009 | 007 |
| Go | 001 | 002 | — / 010 | — | 009 | 007 |
| PHP | 001 | 002 | 003, 010 | 004 | 009 | 007 |
| Ruby | 001 | 002 | — / 010 | 004 | 009 | 007 |
| Swift / Rust / C / C++ | No source-security patterns registered yet | | | | | |

Rule IDs:
- `REPO-SEC-001`: SQL injection (CWE-89)
- `REPO-SEC-002`: OS command injection (CWE-78)
- `REPO-SEC-003`: dynamic code injection (CWE-95)
- `REPO-SEC-004`: unsafe deserialization (CWE-502)
- `REPO-SEC-005` / `006`: hard-coded secrets and secrets in Git history
- `REPO-SEC-007`: disabled TLS certificate validation (CWE-295)
- `REPO-SEC-008`: debug mode enabled (CWE-489)
- `REPO-SEC-009`: server-side request forgery (CWE-918, OWASP A10:2021)
- `REPO-SEC-010`: server-side template injection (CWE-1336, OWASP A03:2021)
- `REPO-SEC-011`: Mendix Core XPath query built with string concatenation (CWE-643, OWASP A03:2021); same-file variable-to-sink heuristic, tentative confidence

The table describes implemented pattern coverage, not full language or framework support. An em dash means that the source analyzer does not currently register that rule for the language.

## Source and sink evidence

Python SSRF analysis is intra-procedural. It tracks simple assignments and aliases from known request-controlled sources (for example Flask request arguments/forms, request URL/host metadata and common request query/body objects) to explicit outbound HTTP client sinks. The finding records source line/API, sink line/API and the analysis method. It does not perform interprocedural, reflection-aware or whole-program taint analysis.

Python template injection checks explicit dynamic template compilation/rendering sinks such as `render_template_string`, Jinja `Template` / `Environment.from_string`, Mako `Template` and Django `Template`. Only a runtime template argument with an identified request source is reported; static strings and untracked template variables are not flagged.

For JavaScript/TypeScript, Java/Kotlin/Scala, C#, Go, PHP and Ruby, SSRF and template-injection patterns require a request source and a corresponding outbound HTTP/template sink on the same source line. These are bounded heuristics, not cross-line taint analysis. Findings are labelled tentative and include source/sink family metadata. A line match is not proof of exploitability.

The scanner does not treat a function name such as `validate_url` as proof that a URL is safe; a regression fixture confirms that an unverified validator does not erase taint and the finding remains tentative. Static allow-listed destinations are not tainted; fixed destinations with user data only in query parameters are treated as safe API usage. Dynamic destinations require an auditable host allow-list, address-range restrictions and redirect revalidation. Reviewed line-level suppressions use the existing `secguard-ignore` / `nosec` mechanism and must include a human review trail.

## False-positive controls and safe patterns

The regression suite includes negative cases for:
- Parameterized SQL values rather than SQL text concatenation.
- Safe YAML data loading and non-executable serialization paths.
- Static allow-listed outbound URL constants and fixed destinations with request data passed only as query parameters.
- Trusted template files with user values supplied through the template context, not as template source.
- Commented or explicitly suppressed examples.

The scanner does not infer that a dynamic URL is safe merely because a helper has a reassuring name. A dynamic allow-list implementation that cannot be proven from the local source remains a tentative finding for review.

## Resource limits and known gaps

Source files larger than `MAX_SOURCE_BYTES` (1 MiB) are skipped and listed in the report's source-coverage section; the scan is marked partial when such files are skipped. Python source analysis uses bounded per-file AST traversal and per-function state; non-Python checks are line-based. The analyzer does not follow interprocedural data flow, framework-specific routing configuration, reflection, generated code or runtime URL resolution. Swift, Rust, C and C++ currently have maintainability parsing but no registered source-security patterns. These limitations are explicit and must not be presented as complete coverage.


## Mendix custom-widget archives

Mendix `.mpk` custom-widget packages are ZIP archives. SecGuard inspects supported UTF-8 source/configuration members in memory without extracting or executing them. JavaScript/TypeScript and other registered source files use the same repository source rules; supported text configuration is also checked for secrets. Archive/member counts, compressed and uncompressed sizes, compression ratios, path traversal entries, symlinks, encrypted members, oversized files and unreadable archives are bounded. Any skipped or unreadable member is reported as partial source coverage. This does not semantically analyse widget XML properties or prove client-side authorization.


## Git-history coverage status

Git-history secret scanning is opt-out only when explicitly configured. If it is disabled for a scan, the report records `coverage.git_history.status = "disabled"` and adds a scan limitation stating that deleted-secret coverage is incomplete. A disabled history scan must not be represented as complete or clean. Shallow clones, commit caps and timeouts likewise remain explicit partial-coverage outcomes. The regression test `test_disabling_git_history_secret_scan_marks_coverage_partial` protects this contract.
