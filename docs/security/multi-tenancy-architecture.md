# Organisation tenancy and data isolation architecture

**Status:** Proposed for security and product review. **Not implemented or enabled in production.**

## Current-state audit

The current SecGuard deployment is a shared single-organisation workspace. The persistence layer stores application and finding records by application identifier, not by organisation. The existing GitHub sign-in and repository visibility checks are not a substitute for tenant isolation.

| Data area | Current persistence | Tenant treatment required |
|---|---|---|
| Applications and scan history | Postgres `applications` JSONB rows keyed by application ID; local JSON fallback | Organisation-owned; every read/write and list query scoped |
| Findings | Postgres `findings` rows keyed by application ID; local JSON fallback | Organisation-owned through parent application |
| Triage | Postgres `finding_triage` keyed by system/finding | Organisation-owned; compound organisation key |
| Objectives and objective records | Postgres-backed objective stores | Organisation-owned |
| Teams and assignments | Team store and application keys | Organisation-owned; do not equate a team with an organisation |
| Repository display names | `application_names` keyed by repository | Organisation-owned mapping; same repository may be registered independently in different organisations |
| Sessions | Session store keyed to authenticated identity | Identity/session global; organisation membership is separate |
| Privacy requests and legal holds | Privacy store and deletion register | Organisation-owned request scope and tombstones |
| Audit history | Append-only `audit_log` | Organisation context on every tenant action; platform events remain explicitly platform-scoped |
| Advisory cache | Shared OSV/public advisory cache | Global cache is acceptable because entries contain public advisory data, not tenant source or findings |
| Rate limits | Shared Postgres counters | Keep platform protection global; add tenant quotas as a separate policy layer |

## Proposed identity and tenant model

Introduce:

- `organisations`: immutable ID, unique slug, display name, lifecycle state and timestamps.
- `organisation_memberships`: organisation ID, immutable GitHub subject ID, membership state and invitation/activation timestamps.
- `organisation_invitations`: organisation ID, normalized invited identity, expiry, single-use token hash and accepted timestamp.
- `tenant_context`: resolved organisation ID and authenticated subject, created only by server-side membership validation.

Do not derive a tenant from a request header, URL parameter, repository owner, email domain or caller-supplied JSON. The user may select among organisations only after the server has confirmed active membership. The existing shared signed-in-user behaviour must remain unchanged until a separately reviewed access policy and migration are approved. Do not introduce role enforcement incidentally.

## Enforcement model

1. Resolve the authenticated GitHub subject from the verified session.
2. Resolve the selected organisation against active membership on every request.
3. Require tenant context in every tenant-owned service and storage method; reject missing context.
4. Add `organisation_id` to tenant-owned rows and use compound keys/unique constraints that include it.
5. Scope list, detail, update, delete, export, objective, ticket and report queries by organisation ID.
6. Propagate the immutable organisation ID into scheduled work, scan callbacks, queue messages, notifications and evidence exports. Workers must revalidate job ownership before reading or writing data.
7. Use organisation-prefixed object-storage paths and verify the parent record's organisation before serving a file.
8. Add PostgreSQL row-level security as defence in depth. Set the tenant ID transaction-locally from validated server context; never accept a client-controlled database setting.
9. Keep public advisory metadata global, and explicitly mark platform-level operational records that are not tenant-owned.

A missing or invalid tenant context must fail closed. For cross-tenant object identifiers, return the same not-found behaviour as an unknown identifier to avoid disclosing resource existence.

## Migration and rollback

Use an additive, staged migration; do not perform an in-place destructive rewrite:

1. Create organisation, membership and invitation tables. Create one initial organisation representing the current workspace.
2. Add nullable organisation IDs to each tenant-owned table and establish indexes/compound constraints without changing existing reads.
3. Backfill every existing application and dependent record to the initial organisation in a repeatable, auditable migration. Verify counts and orphan detection before proceeding.
4. Deploy dual-read/dual-write compatibility only behind a disabled feature flag; compare old and new query results.
5. Make organisation context mandatory in services, then enforce database not-null and row-level-security policies.
6. Validate restore and deletion propagation using a production-like backup copy. Retain a tested rollback path until the owner approves enablement.
7. Enable multi-organisation access only after cross-tenant security tests and a security review pass.

Rollback must disable the feature flag and restore the previous application version without dropping organisation metadata. Never roll back by assigning data to a different organisation or deleting tenant identifiers.

## Required security and correctness tests

- Missing tenant context is rejected by every tenant-owned service.
- A member can read and mutate only records belonging to an active organisation.
- A guessed application, scan, finding, report, evidence or file ID from another organisation returns not found and does not mutate data.
- Cross-tenant list endpoints, search, exports, objectives, team assignments and ticket operations return no foreign records.
- Background jobs and repository callbacks cannot change the organisation associated with a scan.
- Invitations are single-use, expire, and cannot be replayed or accepted by a different identity.
- Revoked memberships lose access immediately, including existing sessions and long-running operations.
- Backup restore, retention, legal holds and deletion tombstones preserve organisation scope.
- Migration is idempotent; record counts, checksums and relationship counts match before and after.
- RLS blocks accidental unscoped SQL when application-level filters are missing.

## Operational controls and open decisions

Before implementation, agree the organisation lifecycle, membership invitation policy, identity-provider scope, tenant quotas, data residency expectations, and whether platform operators may access tenant content under a break-glass audit procedure. These are product/security decisions, not safe defaults to invent in code.

**Rollout gate:** no multi-tenant production enablement until the data inventory is complete, all owned tables and object paths are scoped, cross-tenant tests pass, backup/restore and deletion propagation are validated, and the security owner approves the migration and rollback evidence.
