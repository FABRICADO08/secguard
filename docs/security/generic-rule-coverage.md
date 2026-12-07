# Generic security-rule coverage inventory

This inventory was audited against the rule classes registered by backend/rules/generic/all_generic_rules(). It lists shipped IDs only; gaps are prioritised separately so a new rule is not introduced under an ID already in use. GET /api/rules remains the runtime source of truth.

## Shipped generic rules

| ID | Rule |
|---|---|
| GEN-API-001 | API documentation is publicly reachable |
| GEN-API-002 | API endpoint responds without authentication |
| GEN-API-003 | GraphQL endpoint is publicly reachable |
| GEN-AUTH-001 | Credentials are submitted over an insecure channel |
| GEN-AUTH-002 | State-changing form has no CSRF token |
| GEN-AUTH-003 | Password field allows browser autocomplete |
| GEN-AUTH-004 | HTTP Basic authentication is used |
| GEN-AUTHZ-001 | Administrative path is reachable from an anonymous crawl |
| GEN-CFG-001 | Sensitive file is publicly accessible |
| GEN-CORS-001 | Cross-origin resource sharing allows the null origin |
| GEN-CORS-002 | Cross-origin requests are allowed to use state-changing methods |
| GEN-CSP-001 | Content-Security-Policy allows unsafe script sources |
| GEN-CSP-002 | Content-Security-Policy allows scripts from any origin |
| GEN-CSP-003 | Content-Security-Policy omits key restrictions |
| GEN-DEP-001 | Component version has known vulnerabilities |
| GEN-DEP-002 | Component is end-of-life or in maintenance mode |
| GEN-HDR-001 | Content-Security-Policy header is missing |
| GEN-HDR-002 | Strict-Transport-Security header is missing |
| GEN-HDR-003 | X-Content-Type-Options header is missing |
| GEN-HDR-004 | Clickjacking protection is missing |
| GEN-HDR-005 | Referrer-Policy header is missing |
| GEN-HDR-006 | Permissions-Policy header is missing |
| GEN-HDR-007 | Cross-origin resource sharing is unrestricted |
| GEN-HDR-008 | Session response can be stored by shared caches |
| GEN-INF-001 | Server software version is disclosed |
| GEN-INF-002 | Directory listing is enabled |
| GEN-INF-004 | robots.txt discloses sensitive paths |
| GEN-INP-001 | Request parameter is reflected unescaped |
| GEN-JS-001 | Secret material is embedded in client-side code |
| GEN-JS-002 | Source map reference is exposed to the browser |
| GEN-JS-003 | Secret material is embedded in a JavaScript file |
| GEN-JS-004 | JavaScript bundle ships a source map reference |
| GEN-SES-001 | Session cookie is missing the Secure flag |
| GEN-SES-002 | Session cookie is missing the HttpOnly flag |
| GEN-SES-003 | Cookie is missing the SameSite attribute |
| GEN-SES-004 | Session cookie is persisted to disk |
| GEN-SES-005 | Cookie is shared with every subdomain |
| GEN-TLS-001 | Application is served over plain HTTP |
| GEN-TLS-002 | Plain HTTP is served without redirecting to HTTPS |
| GEN-TLS-003 | HTTPS page loads resources over HTTP |
| GEN-TLS-004 | Server accepts a deprecated TLS protocol version |
| GEN-TLS-005 | Negotiated TLS cipher suite is weak |
| GEN-TLS-006 | TLS certificate has expired |
| GEN-TLS-007 | TLS certificate chain does not validate |

The rule IDs above are unique in the generic registry. The new cache-control rule uses GEN-HDR-008; it does not reuse an allocated identifier.

## Prioritised gaps and disposition

| Priority | Gap | Disposition |
|---|---|---|
| P1 | Session/authentication cookies combined with explicit shared-cache directives | Implemented as GEN-HDR-008 with positive and negative fixtures. |
| P1 | OSV provenance, query freshness and explicit partial/unavailable status | Implemented in repository scan reports; source failure is no longer indistinguishable from zero advisories. |
| P1 | OSV range types beyond ECOSYSTEM and SEMVER | Unsupported types are surfaced in the advisory record and make coverage partial; no unsupported range is guessed. |
| P1 | Static component advisory and EOL source provenance | Curated records now carry source URLs and review dates. |
| P1 | Offline, repeatable advisory and version-comparison coverage | Versioned OSV fixtures and injected offline poster/fetcher tests are added. |
| P2 | Active SQL injection, SSRF, SSTI and authentication bypass testing from URL scans | Deliberately not added as passive rules. The current URL scanner does not have a safe, non-destructive proof method for these classes; speculative probes would create false positives or affect targets. Repository code analysis and platform-specific model analysis remain the appropriate evidence sources. |
| P2 | New framework-specific EOL data | Add only when a first-party lifecycle source and a defensible version boundary are available; do not infer support from release age alone. |

## Rule quality gates

Every new rule must:
- use a unique stable ID and appear exactly once in GET /api/rules;
- define severity, confidence, category, rationale, evidence and remediation;
- include positive and negative fixtures, including malformed or ambiguous input where relevant;
- avoid including secrets or cookie values in evidence;
- avoid active/destructive probing unless the scanner has explicit authorization and a safe test protocol.

Run the generic rule suite and the API catalogue test whenever the registry changes. Update this inventory in the same pull request as any new rule.
