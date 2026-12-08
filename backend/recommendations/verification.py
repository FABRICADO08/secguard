"""Rule-aware verification steps for normalized findings."""

from __future__ import annotations

from typing import Any


RULE_VERIFICATION: dict[str, tuple[str, ...]] = {
    "REPO-DEP-001": (
        "Update the affected manifest and lockfile to a version outside every reported advisory range.",
        "Run the ecosystem's reproducible install and test suite, then rescan and confirm the resolved version is no longer affected.",
    ),
    "REPO-DEP-002": (
        "Replace the deprecated package or document an approved exception with an owner and review date.",
        "Resolve the lockfile again and verify the deprecated package is absent or the exception is recorded.",
    ),
    "REPO-DEP-003": (
        "Review upstream release and maintenance activity; migrate to a maintained alternative if the package is abandoned.",
        "Verify the replacement is maintained and run the affected application's regression tests.",
    ),
    "REPO-DEP-004": (
        "Replace the archived dependency with an actively maintained project or document an accepted exception.",
        "Confirm the selected upstream repository is not archived and rerun dependency inventory.",
    ),
    "REPO-DEP-005": (
        "Plan an upgrade to a supported release, preferring a compatible release line when available.",
        "Run compatibility and regression tests, resolve the lockfile and rescan the resulting version.",
    ),
    "REPO-DEP-006": (
        "Pin the dependency to an exact version or commit and commit the corresponding lockfile.",
        "Perform a clean install from the lockfile twice and verify both installs resolve the same package version.",
    ),
    "REPO-DEP-007": (
        "Review the registry's maintainer metadata and confirm the package owner and release process with the application owner.",
        "Recheck registry metadata on a later scan; treat maintainer concentration as a review signal, not proof of compromise.",
    ),
    "REPO-SUP-001": (
        "Compare the package name, publisher, registry namespace and upstream project before deciding whether it is legitimate.",
        "If impersonation is confirmed, remove the package and replace it with the intended upstream package; then rescan the lockfile.",
    ),
    "REPO-SUP-002": (
        "Review publisher provenance, release history and usage context before accepting the package.",
        "Record the review decision and rerun the dependency scan to confirm the package metadata and version.",
    ),
    "REPO-SEC-001": (
        "Bind untrusted values as query parameters; do not concatenate them into SQL text.",
        "Run negative integration tests with SQL metacharacters and verify they are treated only as data.",
    ),
    "REPO-SEC-002": (
        "Invoke the executable with an argument array and avoid passing untrusted values through a shell.",
        "Run tests with spaces, quotes, command separators and shell metacharacters; verify no extra command executes.",
    ),
    "REPO-SEC-003": (
        "Remove dynamic evaluation of untrusted input and use a data-only parser or fixed dispatch table.",
        "Run malicious-payload tests and verify the input is parsed as data rather than executed.",
    ),
    "REPO-SEC-004": (
        "Use a data-only deserializer or an explicit type allow-list for untrusted input.",
        "Test benign and malicious serialized payloads and verify arbitrary object construction is rejected.",
    ),
    "REPO-SEC-005": (
        "Revoke and rotate the exposed credential before removing it from source; load the replacement from a secret store.",
        "Verify the old credential is rejected, the new value is not present in the repository, and the current-tree secret scan is clean.",
    ),
    "REPO-SEC-006": (
        "Revoke and rotate the credential; history rewriting alone does not invalidate a leaked secret.",
        "Verify the old credential is rejected and rerun bounded history scanning after the repository history has been remediated.",
    ),
    "REPO-SEC-007": (
        "Restore certificate validation and add the issuing private CA to the trust store when required.",
        "Run a TLS handshake test with a trusted certificate and confirm invalid or expired certificates are rejected.",
    ),
    "REPO-SEC-008": (
        "Disable debug mode in production configuration and ensure the deployment default is off.",
        "Inspect the effective production configuration and verify debug endpoints and verbose error pages are disabled.",
    ),
    "REPO-IAC-001": (
        "Set an unprivileged user in the final container image stage.",
        "Build the final image and inspect its configured user; verify the container process is not UID 0.",
    ),
    "REPO-IAC-002": (
        "Pin the base image to a reviewed version and preferably an immutable digest.",
        "Rebuild the image and verify the resolved base-image digest matches the reviewed pin.",
    ),
    "REPO-IAC-003": (
        "Rotate the exposed value and inject the replacement at runtime or through a build secret mount.",
        "Inspect the built image configuration and layers with a secret scanner; verify the old credential is rejected.",
    ),
    "REPO-IAC-004": (
        "Download the remote file separately and verify its published checksum or signature before execution.",
        "Run the build and verify checksum/signature validation fails when the downloaded file is modified.",
    ),
    "REPO-IAC-005": (
        "Remove privileged mode and host-level access; apply the least-privilege pod security context.",
        "Run a Kubernetes manifest policy check and verify the rendered workload no longer requests host privileges.",
    ),
    "REPO-IAC-006": (
        "Set runAsNonRoot and a non-zero runAsUser at the appropriate pod or container scope.",
        "Validate the manifest and inspect the effective pod security context in a non-production cluster.",
    ),
    "REPO-IAC-007": (
        "Set CPU and memory limits for every container in the workload.",
        "Validate the manifest and inspect the admitted workload to confirm every container has resource limits.",
    ),
    "REPO-IAC-008": (
        "Disable public storage access and use private networking or identity-based access.",
        "Inspect the effective cloud resource policy and test that anonymous/public reads are denied.",
    ),
    "REPO-IAC-009": (
        "Restrict administrative ingress to approved source ranges or a managed private access path.",
        "Inspect the effective firewall/security-group rules and test connectivity from an untrusted external source.",
    ),
    "REPO-IAC-010": (
        "Disable public database access and route clients through private networking.",
        "Inspect the effective database configuration and verify public connection attempts are rejected.",
    ),
    "REPO-IAC-011": (
        "Enable encryption at rest using the platform-supported key configuration.",
        "Inspect the effective resource encryption settings and verify newly written data uses the configured encryption.",
    ),
    "REPO-IAC-012": (
        "Declare least-privilege workflow token permissions at workflow or job scope.",
        "Inspect the effective permissions for each job and verify write scopes are absent unless explicitly required.",
    ),
    "REPO-IAC-013": (
        "Keep untrusted pull-request code out of privileged pull_request_target workflows.",
        "Test a pull request from a fork and verify its code cannot execute in a privileged workflow context.",
    ),
    "REPO-IAC-014": (
        "Pass untrusted event values through environment variables and quote them as data in shell commands.",
        "Run a test pull request with shell metacharacters in the affected field and verify they are not executed.",
    ),
    "REPO-IAC-015": (
        "Pin third-party workflow actions to full commit SHAs and retain the human-readable release in a comment.",
        "Validate every action reference in the workflow and confirm third-party references are immutable SHAs.",
    ),
    "REPO-IAC-016": (
        "Disable public blob access and use private endpoints or identity-based access.",
        "Inspect the deployed storage account setting and verify anonymous blob access is denied.",
    ),
    "REPO-IAC-017": (
        "Disable public network access and use the intended private connectivity path.",
        "Inspect the deployed resource setting and verify public network requests are rejected.",
    ),
    "REPO-IAC-018": (
        "Require TLS 1.2 or newer for the affected Azure resource.",
        "Inspect the deployed minimum TLS setting and test that obsolete protocol negotiation is rejected.",
    ),
    "MXSEC-101": (
        "Restrict entity CRUD permissions to the smallest required module roles and validate XPath constraints.",
        "Re-export the model and run role-specific tests for allowed and denied create, read, update and delete operations.",
    ),
    "MXSEC-102": (
        "Define explicit entity access rules and deny access by default for roles that do not need the entity.",
        "Re-export the model and verify each application role has the intended entity access.",
    ),
    "MXSEC-106": (
        "Restrict sensitive attributes to approved roles and remove unnecessary exposure.",
        "Run role-specific tests and verify unauthorised roles cannot retrieve the sensitive attributes.",
    ),
    "MXSEC-201": (
        "Enable entity access where possible; otherwise enforce least-privilege module roles and object-level checks in the microflow.",
        "Re-export the model and test the microflow as an unauthorised role and against records owned by another user.",
    ),
    "MXSEC-202": (
        "Enforce object-level authorization before each mutating activity or restore entity access.",
        "Test create, change, delete and commit paths with both owned and unowned records.",
    ),
    "MXSEC-203": (
        "Review the called Java action source for direct database access and missing authorization/ownership checks.",
        "Run Java-action tests for authorised and unauthorised callers; model-export evidence alone cannot verify the Java implementation.",
    ),
    "MXSEC-401": (
        "Use restrictive association delete behaviour or an explicit soft-delete workflow where related data must be retained.",
        "In a non-production model, delete a representative source object and verify the intended related-record retention behaviour.",
    ),
    "OSSEC-101": (
        "Assign the intended application roles to the screen and keep anonymous access only when explicitly approved.",
        "Test the screen as anonymous and as each intended role; verify unauthorised requests are denied.",
    ),
    "OSSEC-102": (
        "Require the intended authentication scheme for the exposed API method.",
        "Call the operation without credentials and with an authorised identity; verify the unauthenticated request is rejected.",
    ),
    "OSSEC-103": (
        "Remove public write access or enforce explicit module and role permissions for each write operation.",
        "Test create/update/delete calls from authorised and unauthorised consuming modules.",
    ),
    "OSSEC-104": (
        "Remove the secret from the default property value, rotate it and inject it through the deployment secret store.",
        "Verify the old credential is rejected and exported model/configuration contains no secret value.",
    ),
    "OSSEC-105": (
        "Enable the platform-supported encryption or tokenisation for the sensitive attribute.",
        "Inspect effective encryption settings and verify the value is protected in storage and backups.",
    ),
    "OSSEC-106": (
        "Use parameter binding for every user-controlled SQL value.",
        "Run injection-focused tests with quotes, comments and boolean payloads and verify the query remains data-bound.",
    ),
    "OSSEC-107": (
        "Use HTTPS with certificate validation for the consumed API endpoint.",
        "Verify the configured endpoint uses HTTPS and invalid certificates fail the connection.",
    ),
}


CATEGORY_VERIFICATION: dict[str, tuple[str, ...]] = {
    "authentication": (
        "Repeat the scan using the same authenticated and unauthenticated contexts.",
        "Verify unauthenticated requests are rejected and authorised users retain only their intended access.",
    ),
    "authorization": (
        "Test the affected operation as an authorised principal and an unauthorised principal.",
        "Verify object ownership and role boundaries deny access to data or actions outside the principal's scope.",
    ),
    "transport": (
        "Repeat the TLS/HTTPS check against the affected endpoint.",
        "Verify the connection negotiates an approved protocol and rejects invalid certificates or insecure transport.",
    ),
    "information-disclosure": (
        "Request the affected resource without the required privileges and inspect the response.",
        "Verify sensitive values are absent and any exposed credential has been revoked.",
    ),
    "input-validation": (
        "Run negative tests using malformed and adversarial input at the affected source/sink.",
        "Verify the input is handled as data and cannot trigger the reported injection or deserialization behaviour.",
    ),
    "configuration": (
        "Validate the effective configuration with the platform-native validator or deployment inspection.",
        "Repeat the SecGuard scan and confirm the same configuration evidence is no longer present.",
    ),
    "api": (
        "Call the affected API with no credentials, insufficient privileges and an authorised identity.",
        "Verify each response matches the documented authentication and authorization policy.",
    ),
    "supply-chain": (
        "Resolve the dependency manifest and lockfile from a clean environment.",
        "Run the application test suite and rescan to verify the resolved package and advisory state.",
    ),
    "licensing": (
        "Regenerate the software inventory and validate the selected SPDX expression and obligations.",
        "Record approval from the designated licence/compliance owner before accepting the dependency.",
    ),
    "maintainability": (
        "Rerun the repository quality analysis after the change.",
        "Run the affected test suite and verify the reported metric or finding has improved without regressions.",
    ),
}


PLATFORM_VERIFICATION: dict[str, tuple[str, ...]] = {
    "Mendix": (
        "Export the same Mendix project with its recorded Studio Pro/MxBuild version and rerun the model scan.",
        "Run role-specific application tests against the affected entity, page or microflow in a non-production environment.",
    ),
    "OutSystems": (
        "Export the affected OutSystems module and rerun the model scan.",
        "Test the affected screen, API operation or entity permissions using the intended application roles.",
    ),
    "Repository": (
        "Run the repository scan again against the same commit or an explicitly recorded successor commit.",
        "Run the relevant build, test, dependency or infrastructure validator and confirm the finding's evidence is gone.",
    ),
}


def verification_for(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a non-empty, evidence-aware verification path for a finding."""
    rule_id = str(finding.get("rule_id") or "")
    platform = str(finding.get("platform") or "")
    category = str(finding.get("category") or "")
    if rule_id in RULE_VERIFICATION:
        return {
            "status": "rule-specific",
            "method": "automated-and-manual",
            "steps": list(RULE_VERIFICATION[rule_id]),
        }
    if platform in PLATFORM_VERIFICATION:
        return {
            "status": "platform-specific",
            "method": "manual-and-rescan",
            "steps": list(PLATFORM_VERIFICATION[platform]),
        }
    if category in CATEGORY_VERIFICATION:
        return {
            "status": "category-specific",
            "method": "manual-and-rescan",
            "steps": list(CATEGORY_VERIFICATION[category]),
        }
    return {
        "status": "manual-review-required",
        "method": "manual",
        "steps": [
            "Review the finding evidence and identify the effective control or code path that produced it.",
            "Repeat the same scan with the same target and access context and confirm the condition is no longer present.",
        ],
        "note": "No rule-specific or category-specific verification procedure is registered; do not infer a fix from the title alone.",
    }
