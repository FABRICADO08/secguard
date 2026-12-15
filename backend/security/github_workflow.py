"""Install and inspect the SecGuard GitHub Actions workflow in a repository."""

from __future__ import annotations

import base64
import re


WORKFLOW_PATH = ".github/workflows/secguard.yml"
CHECKOUT_ACTION_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
PREVIOUS_SECGUARD_ACTION_SHAS = (
    "052110c15f8c5142eb75764e04d25aabf4644981",
    "5586b3ff7ab8c69edcc3a5619974021fb3229b26",
    "063bb704ee2ad683f3a19f6393e470501fb598c7",
    "c017a832413f08279bc8c019003b25b67393985b",
    "42b41922c77c4652be47528f30f0d805bb9c7777",
    "36e5fcc221820517a488e8f4cc25c28c27919077",
    "a5ef21c4236285de57b1f6543899f1bd45d63371",
    "ebef263c0cd57e5cf342e3c124f8facade01caaa",
    "eff9f388e02624ad65529e12b624d9f72fdb615c",
)
# Immutable action release with retry-safe uploads and per-attempt OIDC refresh.
SECGUARD_ACTION_SHA = "cbb72843b72ac2259704e7991353bfbda96eb695"

# The action is hosted in SecGuard itself; the target repository does not need
# to contain a copy of the SecGuard source code.
WORKFLOW_TEMPLATE = """# Installed by SecGuard. Edit this file to customise scan behaviour.
name: SecGuard

on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:
  push:

permissions:
  contents: read
  security-events: write
  pull-requests: write
  id-token: write

concurrency:
  group: secguard-${{ github.ref }}
  cancel-in-progress: true

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          ref: ${{ github.ref }}
          fetch-depth: 0
          submodules: recursive
      - uses: FABRICADO08/secguard@5586b3ff7ab8c69edcc3a5619974021fb3229b26
        with:
          application-name: ${{ vars.SECGUARD_APPLICATION_NAME }}
          # Override SECGUARD_URL only when using a different SecGuard deployment.
          server-url: ${{ vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net' }}
          api-token: ${{ secrets.SECGUARD_API_TOKEN }}
          fail-on: none
"""


def _pin_default_action_references(content: str) -> str:
    """Migrate only known generated defaults; preserve repository customizations."""
    content = re.sub(
        r"(?m)^(\s*-\s*uses:\s*)actions/checkout@v4\s*$",
        rf"\1actions/checkout@{CHECKOUT_ACTION_SHA} # v4.2.2",
        content,
    )
    previous_pins = "|".join(re.escape(pin) for pin in PREVIOUS_SECGUARD_ACTION_SHAS)
    content = re.sub(
        rf"(?m)^(\s*-\s*uses:\s*)FABRICADO08/secguard@(?:main|{previous_pins})\s*$",
        rf"\1FABRICADO08/secguard@{SECGUARD_ACTION_SHA}",
        content,
    )
    content = content.replace("  push:\n    branches: [main]", "  push:")
    content = content.replace("          ref: main", "          ref: ${{ github.ref }}")
    return re.sub(
        r"(?m)^(\s*server-url:\s*)\$\{\{\s*vars\.SECGUARD_URL\s*\}\}\s*$",
        r"\1${{ vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net' }}",
        content,
    )


class WorkflowInstallError(Exception):
    """A workflow could not be installed with the current GitHub credentials."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _status(content: str) -> dict:
    scheduled = bool(
        re.search(r"(?m)^\s*schedule\s*:", content)
        and re.search(r"(?m)^\s*(?:-\s*)?cron\s*:", content)
    )
    manual = bool(re.search(r"(?m)^\s*workflow_dispatch\s*:", content))
    oidc_upload = bool(
        re.search(r"(?m)^\s*id-token\s*:\s*write\s*$", content)
        and "FABRICADO08/secguard@" in content
        and "server-url:" in content
    )
    main_checkout = "ref: ${{ github.ref }}" in content
    push_main = "  push:\n" in content
    cancel_previous_runs = bool(
        re.search(r"(?m)^\s*cancel-in-progress:\s*true\s*$", content)
    )
    action_refs = re.findall(r"(?m)^\s*-\s*uses:\s*([^\s#]+)", content)
    secguard_refs = [
        reference for reference in action_refs
        if reference.startswith("FABRICADO08/secguard@")
    ]
    secguard_action_sha = (
        secguard_refs[-1].rsplit("@", 1)[-1]
        if secguard_refs else ""
    )
    immutable_actions = bool(action_refs) and all(
        re.fullmatch(r"[^@]+@[0-9a-f]{40}", reference)
        for reference in action_refs
    )
    return {
        "workflow_installed": True,
        "daily_schedule": scheduled,
        "manual_dispatch": manual,
        "oidc_upload": oidc_upload,
        "main_checkout": main_checkout,
        "push_main": push_main,
        "default_branch_checkout": main_checkout,
        "push_default_branch": push_main,
        "cancel_previous_runs": cancel_previous_runs,
        "submodules": "submodules: recursive" in content,
        "timeout_minutes": 60 if re.search(r"(?m)^\s*timeout-minutes:\s*60\s*$", content) else 0,
        "immutable_actions": immutable_actions,
        "secguard_action_sha": secguard_action_sha,
        "secguard_action_current": f"FABRICADO08/secguard@{SECGUARD_ACTION_SHA}" in secguard_refs,
    }


def manual_scan_issues(status: dict) -> list[str]:
    """Explain why a repository workflow cannot safely upload a manual scan."""
    required = (
        ("daily_schedule", "daily schedule trigger is missing"),
        ("manual_dispatch", "workflow_dispatch trigger is missing"),
        ("oidc_upload", "id-token: write or the SecGuard upload endpoint is missing"),
        ("default_branch_checkout", "checkout does not target the repository default branch"),
        ("secguard_action_current", "SecGuard action pin is not the current validated release"),
    )
    return [message for flag, message in required if not status.get(flag)]


def _decode_workflow_content(payload: dict) -> str:
    try:
        return base64.b64decode(payload.get("content") or "").decode("utf-8", "replace")
    except (ValueError, TypeError):
        return ""


def _pin_existing_workflow(github_auth, user, repository, path, payload, content):
    pinned = _pin_default_action_references(content)
    if pinned == content:
        return content, False

    file_sha = payload.get("sha")
    if not file_sha:
        raise WorkflowInstallError(
            500,
            "GitHub did not return the workflow file revision; action references were not changed.",
        )

    updated = github_auth._api(
        "PUT",
        path,
        user.token,
        json={
            "message": "chore(secguard): pin generated workflow actions",
            "content": base64.b64encode(pinned.encode("utf-8")).decode("ascii"),
            "sha": file_sha,
            "branch": repository.get("default_branch") or "main",
        },
    )
    if updated.status_code not in (200, 201):
        raise WorkflowInstallError(
            updated.status_code,
            f"Could not safely pin the SecGuard workflow actions (HTTP {updated.status_code}).",
        )
    return pinned, True


def _create_workflow(github_auth, user, repository, path):
    encoded = base64.b64encode(WORKFLOW_TEMPLATE.encode("utf-8")).decode("ascii")
    created = github_auth._api(
        "PUT",
        path,
        user.token,
        json={
            "message": "chore(secguard): install daily security scanning workflow",
            "content": encoded,
            "branch": repository.get("default_branch") or "main",
        },
    )
    if created.status_code not in (200, 201):
        message = (
            "GitHub refused to create the workflow. Reconnect SecGuard and approve "
            "the GitHub 'workflow' permission, then try again."
            if created.status_code in (403, 404)
            else f"Could not install the SecGuard workflow (HTTP {created.status_code})."
        )
        raise WorkflowInstallError(created.status_code, message)

    return {
        **_status(WORKFLOW_TEMPLATE),
        "workflow_created": True,
        "workflow_path": WORKFLOW_PATH,
    }


def ensure_workflow(github_auth, user, repository) -> dict:
    """Create the default workflow or pin its generated refs without replacing customizations."""
    path = f"/repos/{repository['name']}/contents/{WORKFLOW_PATH}"
    response = github_auth._api("GET", path, user.token)

    if response.status_code == 200:
        payload = response.json() or {}
        content, updated = _pin_existing_workflow(
            github_auth,
            user,
            repository,
            path,
            payload,
            _decode_workflow_content(payload),
        )
        return {
            **_status(content),
            "workflow_created": False,
            "workflow_updated": updated,
            "workflow_path": WORKFLOW_PATH,
        }

    if response.status_code != 404:
        message = (
            "GitHub denied access to workflow files. Reconnect SecGuard and approve "
            "the GitHub 'workflow' permission, then try again."
            if response.status_code == 403
            else f"GitHub could not check the workflow file (HTTP {response.status_code})."
        )
        raise WorkflowInstallError(response.status_code, message)

    return _create_workflow(github_auth, user, repository, path)
