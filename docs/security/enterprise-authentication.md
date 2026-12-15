# Enterprise authentication and GitHub App architecture

**Status:** Proposed design for security review. GitHub App installation and enterprise SSO are not implemented by this document. Existing sign-in and portfolio visibility remain unchanged.

## Current-state authentication

SecGuard currently uses a GitHub OAuth authorization-code flow with PKCE:

- `/auth/github/login` creates a one-time state value and PKCE verifier and stores them server-side.
- The callback consumes the pending state once, exchanges the code and retrieves the GitHub profile and repository permissions. Successful sign-in and logout events are written to the append-only audit log using the immutable numeric subject ID and request ID; access tokens and mutable login names are not included.
- The browser cookie stores only a random session ID; the GitHub access token is stored in the server-side session store.
- New sign-ins persist the immutable numeric GitHub user ID alongside the mutable login name; legacy sessions without this field remain readable with an explicit `user_id=0` until the next sign-in. This is groundwork only: account linking and migration to a provider-subject identity are not implemented.
- Repository permissions are refreshed at sign-in and used for repository actions.
- The current OAuth scope defaults to `repo workflow read:user`; this is broader than the repository-scoped permission model desired for enterprise installations.
- SecGuard's existing shared signed-in-user visibility behaviour is intentional. This design does not enable roles or change which signed-in users can view the shared portfolio.

The current OAuth integration is not a GitHub App installation and does not provide tenant isolation. Organisation membership and access policies are tracked separately in #120.

## GitHub App installation design

Use a GitHub App for repository operations, keeping human sign-in and repository installation as distinct credentials:

1. An organisation administrator installs the SecGuard GitHub App and selects only the repositories to monitor.
2. Store the immutable GitHub installation ID, account ID/type and selected repository IDs. Do not use repository names as identity keys.
3. Request the minimum permissions needed for product operations. Initial candidate permissions:
   - Metadata: read (required by GitHub).
   - Contents: read, only if repository scanning requires source retrieval.
   - Actions: write, only if SecGuard must dispatch the existing workflow.
   - Checks: read/write only if the integration actually publishes or updates checks.
4. Mint short-lived installation access tokens on demand; never persist long-lived installation tokens. Cache only until their expiry and scope cache keys by installation ID.
5. Validate every repository operation against the installation's current repository selection and state. Handle suspended, deleted and uninstalled installations as immediate access revocation.
6. Use webhooks for installation and repository-selection lifecycle events. Verify `X-Hub-Signature-256` using constant-time HMAC comparison before parsing or acting on the body. Enforce a body-size limit, event allowlist and delivery-ID deduplication. Treat webhook payloads as untrusted.
7. Keep the existing OIDC-authenticated workflow report upload path distinct from installation API credentials; do not accept a repository name or installation ID from a client as proof of identity.

Do not request administration, organisation-membership, secrets or write-content permissions unless a separately approved feature proves they are required.

## Enterprise SSO

Prefer OpenID Connect for the first enterprise SSO implementation because it provides a standard discovery, authorization-code and token-validation flow. SAML 2.0 may be supported through an identity broker when a customer's IdP requires it; do not implement a bespoke SAML parser in the application.

OIDC requirements:

- Validate issuer, audience, signature, expiry, nonce, state and PKCE.
- Pin trusted issuer configuration to an administrator-configured provider; do not accept arbitrary discovery URLs from login requests.
- Use immutable `(issuer, sub)` as the external identity key.
- Validate required email claims only when the provider marks them verified; email is an attribute, not the identity key.
- Support IdP-initiated lifecycle events only through a verified back-channel protocol or short-lived, signed event.

The supported IdPs, tenant-specific issuer configuration, logout semantics and licensing/deployment constraints require product approval before implementation.

## Account linking and takeover prevention

- Add immutable GitHub numeric user ID to stored identity records; login name is mutable and must remain a display attribute.
- Never auto-link accounts because email addresses match, even when one provider reports an email as verified.
- Linking requires a currently authenticated SecGuard session plus fresh reauthentication with both the existing identity and the identity being added.
- Require CSRF protection, one-time short-lived linking state, audit events and notification to the existing account.
- Reject a link when the external subject is already attached to another account.
- Unlinking must require a remaining usable authentication method and must not orphan the account.
- Preserve an explicit recovery path for lost IdP access and provider outages.

## Session lifecycle and revocation

The current random server-side session ID is a sound basis, but the identity model needs explicit revocation controls:

- Persist immutable subject ID, provider, issued-at, last-seen, expiry and revocation state alongside the session.
- Rotate the session ID after authentication, account linking and privilege-affecting changes.
- Provide per-session and all-session revocation. Delete or revoke the server-side session record immediately; do not rely only on cookie expiry.

The GitHub OAuth path now exposes `POST /auth/github/sessions/revoke-all` for the authenticated subject. It revokes all shared-store sessions keyed by the immutable numeric GitHub user ID, clears the current cookie and records an identity lifecycle audit event. Legacy sessions without an immutable subject can revoke only their current session; the application never guesses identity from a mutable login name.
- Revoke GitHub OAuth grants or installation access where supported, but treat server-side session invalidation as the immediate control.
- Recheck membership/installation state on sensitive operations; do not trust a stale repository list for long-running work.
- Expire idle and absolute sessions, and clear cookies on logout.
- Test revocation across multiple workers and process restarts using the shared session store.

## Authorisation boundaries

Authentication proves who signed in; it does not establish organisation ownership. The tenant context and resource isolation model in [the tenancy architecture proposal tracked in issue #120](https://github.com/FABRICADO08/secguard/issues/120) must be implemented before organisation-specific authorisation is enabled.

Do not enable role enforcement by default as a side effect of SSO or GitHub App work. Define any permission model explicitly, document current shared-user behaviour, and require owner approval and cross-tenant tests before changing it.

## Migration and rollout

1. Add immutable external subject identifiers without changing existing login behaviour.
2. Add GitHub App installation records in parallel with the OAuth app.
3. Run both paths in shadow mode and compare repository visibility/dispatch decisions.
4. Require security review of App permissions, webhook verification, token storage and event replay handling.
5. Add OIDC as an opt-in provider with explicit issuer configuration and tested account linking.
6. Test session revocation, provider outage, installation suspension/uninstall, repository deselection and rollback.
7. Enable enterprise identity and App installation only after the owner approves the migration and recovery plan.

Rollback must preserve existing OAuth sign-in, existing server-side sessions until expiry/revocation, and the current shared-portfolio behaviour. Never silently convert a login-name identity to a different external subject.

## Security review checklist

- [ ] GitHub App permissions justified per endpoint and reviewed.
- [ ] Webhook signature, replay, duplicate delivery and oversized-body tests pass.
- [ ] Installation/repository ownership is checked at every operation.
- [ ] Installation tokens are short-lived and never logged or persisted.
- [ ] OIDC issuer/audience/nonce/state/signature/PKCE validation tests pass.
- [ ] Account linking and unlinking cannot be completed with email matching alone.
- [ ] Session revocation is immediate across workers and restarts.
- [ ] Existing OAuth sign-in and shared-user visibility regressions pass.
- [ ] Recovery and rollback are tested before production enablement.
