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
    if rule_id.startswith(("REPO-SEC-", "REPO-SECRET-")):
        return {
            "step": (
                "Re-run secret detection, including configured Git history coverage. "
                "Confirm the credential is revoked or rotated and no active copy remains."
            ),
            "method": "secret-history-rescan-and-credential-rotation",
            "expected_result": "No active secret remains and the exposed credential has been rotated or revoked.",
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
