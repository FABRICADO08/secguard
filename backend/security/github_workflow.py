"""Install and inspect the SecGuard GitHub Actions workflow in a repository."""

from __future__ import annotations

import base64
import re


WORKFLOW_PATH = ".github/workflows/secguard.yml"

# The action is hosted in SecGuard itself; the target repository does not need
# to contain a copy of the SecGuard source code.
WORKFLOW_TEMPLATE = """# Installed by SecGuard. Edit this file to customise scan behaviour.
name: SecGuard

on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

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
    steps:
      - uses: actions/checkout@v4
        with:
          ref: main
          fetch-depth: 0
      - uses: FABRICADO08/secguard@main
        with:
          application-name: ${{ vars.SECGUARD_APPLICATION_NAME }}
          server-url: ${{ vars.SECGUARD_URL }}
          api-token: ${{ secrets.SECGUARD_API_TOKEN }}
          fail-on: none
"""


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
    main_checkout = bool(re.search(r"(?m)^\s*ref:\s*main\s*$", content))
    return {
        "workflow_installed": True,
        "daily_schedule": scheduled,
        "manual_dispatch": manual,
        "oidc_upload": oidc_upload,
        "main_checkout": main_checkout,
    }


def ensure_workflow(github_auth, user, repository) -> dict:
    """Create the workflow when absent; never overwrite a repository's existing file."""
    path = f"/repos/{repository['name']}/contents/{WORKFLOW_PATH}"
    response = github_auth._api("GET", path, user.token)

    if response.status_code == 200:
        payload = response.json() or {}
        try:
            content = base64.b64decode(payload.get("content") or "").decode("utf-8", "replace")
        except (ValueError, TypeError):
            content = ""
        return {**_status(content), "workflow_created": False, "workflow_path": WORKFLOW_PATH}

    if response.status_code != 404:
        message = (
            "GitHub denied access to workflow files. Reconnect SecGuard and approve "
            "the GitHub 'workflow' permission, then try again."
            if response.status_code == 403
            else f"GitHub could not check the workflow file (HTTP {response.status_code})."
        )
        raise WorkflowInstallError(response.status_code, message)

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
