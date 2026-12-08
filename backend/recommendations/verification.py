"""Rule-family verification steps for remediation recommendations."""

from __future__ import annotations

from typing import Any


def _repository_verification(rule_id: str, evidence: dict[str, Any]) -> dict[str, str] | None:
    if rule_id == "REPO-DEP-001":
        version = str(evidence.get("upgrade_to") or evidence.get("minimum_fix") or "").strip()
        target = f" at {version} or a later supported release" if version else ""
        return {
            "step": (
                "Re-run the repository dependency scan and confirm the affected advisory "
                f"no longer matches after the package upgrade{target}; run the project's tests."
            ),
            "method": "dependency-rescan-and-tests",
            "expected_result": "The advisory is absent and the resolved lockfile version is supported.",
        }
    if rule_id.startswith(("REPO-DEP-", "REPO-SUP-")):
        return {
            "step": (
                "Re-run dependency analysis, inspect the resolved manifest and lockfile, "
                "and confirm the package provenance or maintenance concern is resolved."
            ),
            "method": "dependency-rescan",
            "expected_result": "The dependency finding is absent or has documented accepted risk.",
        }
    if rule_id.startswith("REPO-LIC-"):
        return {
            "step": (
                "Re-run licence inventory and policy evaluation; verify the exact package "
                "licence resolves to an allowed policy outcome or a current approved exception."
            ),
            "method": "licence-policy-rescan",
            "expected_result": "The licence outcome is allowed or covered by a non-expired exception.",
        }
    if rule_id.startswith("REPO-IAC-"):
        return {
            "step": (
                "Re-run the infrastructure scanner and validate the deployment plan or "
                "manifest with the platform's native validator before applying the change."
            ),
            "method": "iac-rescan-and-native-validation",
            "expected_result": "The insecure configuration finding is absent and the plan validates.",
        }
    if rule_id in {"REPO-SEC-005", "REPO-SEC-006", "REPO-IAC-003"}:
        return {
            "step": (
                "Re-run secret detection, including configured Git history coverage. "
                "Confirm the credential is revoked or rotated, rebuild affected artefacts, "
                "and verify no active copy remains."
            ),
            "method": "secret-history-rescan-and-credential-rotation",
            "expected_result": "The exposed credential is revoked or rotated and no active copy remains.",
        }
    if rule_id == "REPO-SEC-007":
        return {
            "step": (
                "Run a TLS handshake test against the affected client or endpoint and "
                "confirm certificate-chain and hostname validation reject invalid certificates."
            ),
            "method": "tls-certificate-validation-test",
            "expected_result": "Invalid, expired and hostname-mismatched certificates are rejected.",
        }
    if rule_id.startswith(("REPO-SEC-", "REPO-SECRET-")):
        return {
            "step": (
                "Re-run the source-security scan and add a negative regression test for "
                "the affected input or execution path."
            ),
            "method": "source-security-rescan-and-regression-test",
            "expected_result": "The unsafe code path is no longer reachable with attacker-controlled input.",
        }
    return None


def _platform_verification(rule_id: str) -> dict[str, str] | None:
    if rule_id.startswith("MXSEC-"):
        return {
            "step": (
                "Import the updated Mendix model and test the affected entity, microflow "
                "or page in a non-production environment using every affected role, "
                "including anonymous access where applicable."
            ),
            "method": "mendix-model-rescan-and-role-tests",
            "expected_result": "Only the intended roles can perform the affected operation or access the data.",
        }
    if rule_id.startswith("OSSEC-"):
        return {
            "step": (
                "Re-export the OutSystems model, re-run analysis, and test the affected "
                "screen, API or entity using anonymous and authenticated roles."
            ),
            "method": "outsystems-model-rescan-and-role-tests",
            "expected_result": "The affected operation is available only to intended roles.",
        }
    return None


def _generic_verification(rule_id: str, category: str) -> dict[str, str]:
    if rule_id.startswith("GEN-SES-"):
        return {
            "step": (
                "Inspect the Set-Cookie response for Secure, HttpOnly and an appropriate "
                "SameSite value, then repeat the session scan."
            ),
            "method": "cookie-header-and-session-rescan",
            "expected_result": "Session cookies use the required security attributes.",
        }
    if rule_id.startswith("GEN-CSP-"):
        return {
            "step": (
                "Re-run the browser policy checks and exercise the affected pages; confirm "
                "the Content-Security-Policy permits required assets without unsafe inline "
                "or wildcard sources."
            ),
            "method": "csp-rescan-and-browser-regression",
            "expected_result": "The policy blocks untrusted script sources without breaking required application behaviour.",
        }
    if rule_id.startswith("GEN-CORS-"):
        return {
            "step": (
                "Send preflight and actual requests from an approved origin and an untrusted "
                "origin; verify only the approved origin receives the required CORS headers."
            ),
            "method": "cors-origin-matrix",
            "expected_result": "Untrusted origins cannot read protected cross-origin responses.",
        }
    if rule_id.startswith("GEN-DEP-"):
        return {
            "step": (
                "Re-run dependency detection and confirm the affected component is upgraded "
                "to a supported version or the documented exposure is mitigated."
            ),
            "method": "web-dependency-rescan",
            "expected_result": "The vulnerable or unsupported component finding is absent.",
        }
    if rule_id.startswith("GEN-TLS-"):
        return {
            "step": (
                "Repeat the TLS scan and test the endpoint with disallowed protocol versions "
                "and invalid certificates."
            ),
            "method": "tls-rescan-and-negative-handshake-tests",
            "expected_result": "Only approved TLS settings are negotiated and invalid certificates are rejected.",
        }
    if rule_id.startswith("GEN-HDR-"):
        return {
            "step": (
                "Request the affected HTTPS endpoint again and inspect the response "
                "header; repeat the scan to confirm the rule no longer matches."
            ),
            "method": "http-response-and-rescan",
            "expected_result": "The required response header is present with the intended value.",
        }
    if category in {"authorization", "authentication"}:
        return {
            "step": (
                "Test the affected operation with an unauthenticated client and each "
                "relevant role; verify denied requests cannot read or change protected data."
            ),
            "method": "role-matrix-and-negative-access-tests",
            "expected_result": "Only explicitly authorized identities can perform the operation.",
        }
    if category == "transport":
        return {
            "step": (
                "Repeat the TLS and transport scan against the affected endpoint and "
                "verify the negotiated protocol and certificate meet the configured policy."
            ),
            "method": "tls-rescan",
            "expected_result": "The endpoint negotiates only approved transport settings.",
        }
    return {
        "step": (
            "Re-run the same scan and confirm the finding is absent. Add a regression "
            "test for the affected behaviour and verify neighbouring controls remain effective."
        ),
        "method": "targeted-rescan-and-regression-test",
        "expected_result": "The original evidence is no longer present and the intended behaviour still works.",
    }


def verification_guidance(finding: dict[str, Any]) -> dict[str, str]:
    """Return a rule-family verification checklist with explicit provenance."""
    rule_id = str(finding.get("rule_id") or "")
    category = str(finding.get("category") or "").lower()
    raw_evidence = finding.get("evidence")
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    specific = _repository_verification(rule_id, evidence)
    if specific:
        return {**specific, "source": "repository-rule-family"}
    platform = _platform_verification(rule_id)
    if platform:
        return {**platform, "source": "platform-rule-family"}
    return {**_generic_verification(rule_id, category), "source": "verification-checklist"}
