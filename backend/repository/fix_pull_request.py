"""
Open a GitHub pull request that upgrades vulnerable dependencies.

The edits are applied to the manifests as they are on the default branch
now, not as they were when scanned, so a declaration that has changed
since is left alone. The signed-in user's GitHub token makes the branch,
commits and pull request, so GitHub records them under that user.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.parse import quote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from backend.repository.dependency import normalize_package

from backend.repository.upgrades import Upgrade, apply_upgrades
from backend.security import github_auth

MESSAGES = {
    "branch_exists": ("A SecGuard fix branch for this scan already exists. Merge or delete it first.", 409),
    "forbidden": ("GitHub refused the change. Check your write access to the repository.", 403),
    "refused": ("GitHub refused the change.", 502),
    "stale": ("The default branch no longer declares these versions. Run a new scan.", 409),
    "validation_failed": ("A proposed manifest edit failed syntax validation. No branch or pull request was created.", 422),
    "conflict": ("The manifest contains conflicting constraints for a package SecGuard is upgrading. No branch or pull request was created.", 409),
}


class FixError(RuntimeError):
    """A GitHub refusal; ``reason`` names its entry in ``MESSAGES``."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class FixRequest:
    token: str
    repository: str
    base: str
    branch: str


def _call(fix: FixRequest, method: str, path: str, missing_ok: bool = False, **kwargs) -> dict | None:
    response = github_auth._api(method, f"/repos/{fix.repository}{path}", fix.token, **kwargs)
    if missing_ok and response.status_code == 404:
        return None
    if response.status_code == 422 and method == "POST" and path == "/git/refs":
        raise FixError("branch_exists")
    if response.status_code in (401, 403, 404):
        raise FixError("forbidden")
    if not response.ok:
        raise FixError("refused")
    return response.json() if response.content else {}


def _validate_manifest(ecosystem: str, text: str) -> str:
    if ecosystem == "npm":
        try:
            document = json.loads(text)
        except json.JSONDecodeError as error:
            raise FixError("validation_failed") from error
        if not isinstance(document, dict):
            raise FixError("validation_failed")
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            if section in document and not isinstance(document[section], dict):
                raise FixError("validation_failed")
        return "package.json JSON syntax, dependency sections and same-package constraints passed"
    if ecosystem == "PyPI":
        pending = ""
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("--hash="):
                if pending:
                    try:
                        Requirement(pending.strip())
                    except InvalidRequirement as error:
                        raise FixError("validation_failed") from error
                    pending = ""
                continue
            if line.startswith(("-", "http://", "https://", "git+", "file:")):
                continue
            line = line.split(" #", 1)[0].strip()
            if not line:
                continue
            if line.endswith("\\"):
                pending += line[:-1] + " "
                continue
            try:
                Requirement(pending + line)
            except InvalidRequirement as error:
                raise FixError("validation_failed") from error
            pending = ""
        if pending:
            raise FixError("validation_failed")
        return "requirements syntax passed"
    raise FixError("validation_failed")


def _preflight_manifest(ecosystem: str, text: str, upgrades: list[Upgrade]) -> str:
    check = _validate_manifest(ecosystem, text)
    if ecosystem == "npm":
        document = json.loads(text)
        sections = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
        for upgrade in upgrades:
            for section in sections:
                spec = (document.get(section) or {}).get(upgrade.name)
                if not isinstance(spec, str):
                    continue
                prefix = spec[:1] if spec[:1] in {"^", "~", "="} else ""
                raw_version = spec[1:] if prefix else spec
                try:
                    current, target = Version(raw_version), Version(upgrade.target)
                except InvalidVersion as error:
                    raise FixError("validation_failed") from error
                if prefix == "^":
                    if current.major:
                        compatible = target.major == current.major
                    elif current.minor:
                        compatible = target.major == 0 and target.minor == current.minor
                    else:
                        compatible = target.major == 0 and target.minor == 0 and target.micro == current.micro
                elif prefix == "~":
                    compatible = target.major == current.major and target.minor == current.minor
                else:
                    compatible = target == current
                if not compatible:
                    raise FixError("conflict")
        return check
    if ecosystem != "PyPI":
        return check
    requirements = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        line = line.split(" #", 1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith(("http://", "https://", "git+", "file:")) or "--hash=" in line:
            continue
        try:
            requirements.append(Requirement(line))
        except InvalidRequirement as error:
            raise FixError("validation_failed") from error
    try:
        for upgrade in upgrades:
            package = normalize_package("PyPI", upgrade.name)
            target = Version(upgrade.target)
            for requirement in requirements:
                if normalize_package("PyPI", requirement.name) == package and requirement.specifier:
                    if target not in requirement.specifier:
                        raise FixError("conflict")
    except InvalidVersion as error:
        raise FixError("validation_failed") from error
    return "requirements syntax and same-package constraints passed"


def _edits(fix: FixRequest, upgrades: list[Upgrade]) -> list[tuple[str, str, str, list[Upgrade]]]:
    by_manifest: dict[str, list[Upgrade]] = {}
    for upgrade in upgrades:
        by_manifest.setdefault(upgrade.manifest, []).append(upgrade)
    edits = []
    for manifest, planned in by_manifest.items():
        document = _call(fix, "GET", f"/contents/{quote(manifest)}", missing_ok=True, params={"ref": fix.base})
        if document is None:
            continue
        text = base64.b64decode(document.get("content") or "").decode("utf-8")
        changed, applied = apply_upgrades(text, planned)
        if applied:
            edits.append((manifest, document["sha"], changed, applied))
    return edits


def _body(applied: list[Upgrade], validations: list[dict[str, str]]) -> str:
    rows = "\n".join(
        f"| {item.name} | {item.manifest} | {item.spec} | {item.new_spec()} | "
        f"{', '.join(item.advisories) or '-'} | "
        f"{'Major upgrade: manual API compatibility review required' if item.breaking else 'Within current major; CI compatibility checks still required'} |"
        for item in applied
    )
    validation_rows = "\n".join(
        f"- {item['manifest']}: {item['status']} — {item['check']}."
        for item in validations
    )
    lockfile_note = (
        "Lockfile generation was skipped: SecGuard does not currently rewrite npm package-lock/yarn/pnpm "
        "lockfiles or Python pip-tools/Poetry/uv lockfiles. Regenerate the matching lockfile and review the "
        "resolved tree before merging."
    )
    return (
        "SecGuard found known vulnerabilities in these direct dependencies. Proposed versions come from the "
        "scan's advisory remediation metadata and select the smallest known fixed release, preferring a "
        "non-breaking target when available.\n\n"
        "| Package | Manifest | From | To | Advisories | Compatibility risk |\n"
        "|---|---|---|---|---|---|\n"
        f"{rows}\n\n"
        "### Preflight validation\n"
        f"{validation_rows}\n\n"
        "### Checks not run\n"
        "- Dependency installation/resolution and the repository test suite were not run by SecGuard; review the PR's CI results before merging.\n"
        f"- {lockfile_note}\n\n"
        "The change is committed to a dedicated SecGuard branch and opened as a pull request; the protected "
        "default branch is never modified directly. Only the signed-in user's GitHub token is used."
    )


def _delete_branch(fix: FixRequest) -> None:
    try:
        github_auth._api("DELETE", f"/repos/{fix.repository}/git/refs/heads/{quote(fix.branch)}", fix.token)
    except github_auth.requests.RequestException:
        pass


def _commit(fix: FixRequest, edits: list[tuple[str, str, str, list[Upgrade]]]) -> None:
    for manifest, sha, text, items in edits:
        _call(fix, "PUT", f"/contents/{quote(manifest)}", json={
            "message": "Upgrade " + ", ".join(f"{item.name} to {item.target}" for item in items),
            "content": base64.b64encode(text.encode("utf-8")).decode("ascii"),
            "sha": sha,
            "branch": fix.branch,
        })


def open_fix_pull_request(fix: FixRequest, upgrades: list[Upgrade]) -> dict:
    """
    Create the branch, commit each manifest and open the pull request.

    A failure after the branch exists deletes it again, so a retry is not
    refused as an existing fix branch.
    """
    edits = _edits(fix, upgrades)
    if not edits:
        raise FixError("stale")
    applied = [upgrade for _, _, _, items in edits for upgrade in items]
    validations = [
        {
            "manifest": manifest,
            "status": "passed",
            "check": _preflight_manifest(items[0].ecosystem, text, items),
        }
        for manifest, _, text, items in edits
    ]
    head = _call(fix, "GET", f"/git/ref/heads/{quote(fix.base)}")
    _call(fix, "POST", "/git/refs", json={"ref": f"refs/heads/{fix.branch}", "sha": head["object"]["sha"]})
    try:
        _commit(fix, edits)
        pull = _call(fix, "POST", "/pulls", json={
            "title": f"Upgrade {len(applied)} vulnerable dependenc{'y' if len(applied) == 1 else 'ies'}",
            "head": fix.branch,
            "base": fix.base,
            "body": _body(applied, validations),
        })
    except (FixError, github_auth.requests.RequestException):
        _delete_branch(fix)
        raise
    return {
        "url": pull.get("html_url", ""),
        "number": pull.get("number"),
        "upgrades": [item.to_dict() for item in applied],
        "validations": validations,
        "lockfiles_updated": [],
        "protected_branch_modified": False,
    }
