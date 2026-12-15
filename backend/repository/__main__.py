"""
Command line entry point, used by the SecGuard GitHub Action:

    python -m backend.repository scan . --output report.json --sarif secguard.sarif
    python -m backend.repository review --report report.json --pull 12
    python -m backend.repository gate --report head.json --baseline base.json
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import requests

from backend.portfolio.objectives import CATALOGUE, gate, gate_markdown
from backend.repository import __version__
from backend.repository.ide import serve as serve_ide
from backend.repository.ide import serve as serve_lsp
from backend.repository.config import RepositoryConfigError, load_config, validate_config
from backend.security.github_oidc import AUDIENCE as GITHUB_OIDC_AUDIENCE
from backend.repository.mendix import find_projects
from backend.repository.registry import HttpFetcher, offline_fetcher
from backend.repository.offline_bundle import OfflineBundleError, OfflineSnapshot, RecordingSnapshot
from backend.repository.manifests import RepositoryScanLimitError
from backend.repository.sarif import to_sarif
from backend.repository.sbom import cyclonedx, spdx
from backend.repository.scanner import scan_repository
from backend.repository.suggestions import SEVERITY_RANK, GitHubClient, build_review
from backend.repository.vulnerabilities import http_poster
from backend.storage import application_names


def _write(path: str, document: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(document, indent=2), encoding="utf-8")


def _oidc_token(audience: str) -> str:
    """A GitHub Actions OIDC token, proving which repository is uploading."""

    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")

    if not url or not token:
        return ""

    response = requests.get(
        url,
        params={"audience": audience},
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()

    return str(response.json().get("value") or "")


def _transient_upload_response(response) -> bool:
    """Retry gateway/startup failures, but never retry structured application errors."""
    status = int(response.status_code)
    if status in {429, 502, 503, 504}:
        return True
    if status != 500:
        return False
    headers = getattr(response, "headers", {}) or {}
    return not getattr(response, "text", "") and not headers.get("Content-Type")


def _upload_retry_delay(retry_delays, attempt: int, response=None) -> int:
    """Use a bounded server Retry-After hint, falling back to local backoff."""
    fallback = retry_delays[attempt]
    headers = getattr(response, "headers", {}) or {}
    value = headers.get("Retry-After")
    try:
        requested = int(str(value).strip())
    except (TypeError, ValueError):
        return fallback
    return min(max(requested, 1), 60)


def _upload_retry_exhausted(attempt: int, error: Exception) -> SystemExit:
    return SystemExit(
        "SecGuard upload failed after "
        f"{attempt + 1} attempts because of a temporary network "
        f"{type(error).__name__}. The scan report, SARIF and SBOM were "
        "retained in the secguard-report GitHub Actions artifact. "
        "Retry the workflow after the SecGuard service is healthy."
    )


def _retry_upload_network(error: Exception, attempt: int, retry_delays, phase: str) -> bool:
    if attempt >= len(retry_delays):
        raise _upload_retry_exhausted(attempt, error) from error
    delay = retry_delays[attempt]
    print(
        f"SecGuard {phase} failed temporarily ({type(error).__name__}); "
        f"retrying in {delay}s.",
        file=sys.stderr,
        flush=True,
    )
    time.sleep(delay)
    return True


def _refresh_upload_token(attempt: int, retry_delays) -> str | None:
    try:
        token = _oidc_token(GITHUB_OIDC_AUDIENCE)
    except (requests.Timeout, requests.ConnectionError) as error:
        if attempt >= len(retry_delays):
            raise _upload_retry_exhausted(attempt, error) from error
        _retry_upload_network(error, attempt - 1, retry_delays, "OIDC refresh")
        return None
    if not token:
        raise SystemExit(
            "Could not refresh the short-lived GitHub OIDC upload identity. "
            "The report, SARIF and SBOM remain in the secguard-report artifact."
        )
    return token


def _post_report(url: str, report: dict[str, Any], bearer: str, timeout):
    headers = {"Authorization": f"Bearer {bearer}"}
    return requests.post(url, json=report, headers=headers, timeout=timeout)


def _oidc_upload_rejected(response) -> SystemExit:
    return SystemExit(
        "Upload failed with HTTP 401: SecGuard rejected the GitHub Actions identity. "
        "Register this exact repository in the SecGuard app, verify that its default "
        "branch is the repository's configured default branch and that "
        ".github/workflows/secguard.yml exists there, then rerun the scan. "
        "The report was generated locally but was not saved to SecGuard. "
        f"Server response: {response.text[:500]}"
    )


def _upload_http_failure(response, attempt: int) -> SystemExit:
    detail = response.text[:500] or (
        f"empty response body; content-type={response.headers.get('Content-Type', '')}; "
        f"final-url={response.url}"
    )
    return SystemExit(
        f"Upload failed with HTTP {response.status_code} after {attempt + 1} attempt(s): {detail}"
    )


@dataclass(frozen=True)
class _UploadAttemptContext:
    timeout: tuple[int, int]
    attempt: int
    retry_delays: tuple[int, ...]
    use_oidc: bool


@dataclass(frozen=True)
class _UploadOptions:
    url: str
    report: dict[str, Any]
    timeout: tuple[int, int]
    retry_delays: tuple[int, ...]
    use_oidc: bool


def _upload_attempt(
    options: _UploadOptions, bearer: str, attempt: int
) -> dict[str, Any] | None:
    try:
        response = _post_report(
            options.url, options.report, bearer, options.timeout
        )
    except (requests.Timeout, requests.ConnectionError) as error:
        _retry_upload_network(
            error, attempt, options.retry_delays, "upload"
        )
        return None

    if response.status_code == 401 and options.use_oidc:
        raise _oidc_upload_rejected(response)
    if response.status_code < 400:
        return response.json()
    if (
        _transient_upload_response(response)
        and attempt < len(options.retry_delays)
    ):
        delay = _upload_retry_delay(
            options.retry_delays, attempt, response
        )
        print(
            f"SecGuard upload temporarily unavailable (HTTP {response.status_code}); "
            f"retrying in {delay}s.",
            file=sys.stderr,
            flush=True,
        )
        time.sleep(delay)
        return None
    raise _upload_http_failure(response, attempt)


def upload(report: dict[str, Any], server: str, api_token: str) -> dict[str, Any]:
    server = server.rstrip("/")
    oidc_bearer = _oidc_token(GITHUB_OIDC_AUDIENCE)
    use_oidc = bool(oidc_bearer)
    if not use_oidc and not api_token:
        raise SystemExit("No GitHub OIDC token or SECGUARD_API_TOKEN available for upload.")

    options = _UploadOptions(
        url=f"{server}/api/repository/scans",
        report=report,
        timeout=(15, 180),
        retry_delays=(5, 10, 20, 30, 30, 30),
        use_oidc=use_oidc,
    )
    for attempt in range(len(options.retry_delays) + 1):
        if use_oidc and attempt:
            oidc_bearer = _refresh_upload_token(
                attempt, options.retry_delays
            )
            if oidc_bearer is None:
                continue
        bearer = oidc_bearer if use_oidc else api_token
        result = _upload_attempt(options, bearer, attempt)
        if result is not None:
            return result
    raise SystemExit("Upload failed after the configured transient-error retries.")

def _configure_secret_history(arguments: argparse.Namespace, options: dict[str, Any]) -> None:
    if arguments.history:
        options["secret_history"] = True
    elif arguments.no_history:
        options["secret_history"] = False


def _offline_scan_options(arguments: argparse.Namespace) -> dict[str, Any]:
    if not arguments.offline_bundle:
        return {"fetch": offline_fetcher, "offline_mode": True}
    snapshot = OfflineSnapshot.load(
        arguments.offline_bundle,
        max_age_days=arguments.offline_max_age_days,
    )
    return {
        "fetch": snapshot,
        "post": snapshot.post,
        "offline_snapshot": snapshot,
        "offline_mode": True,
    }


def _online_scan_options(arguments: argparse.Namespace, github_token: str):
    fetcher = HttpFetcher()
    recorder = (
        RecordingSnapshot(fetcher, http_poster)
        if arguments.export_offline_bundle else None
    )
    options: dict[str, Any] = {
        "fetch": recorder or fetcher,
        "post": recorder.post if recorder else http_poster,
    }
    if github_token:
        options["github_fetch"] = HttpFetcher({"Authorization": f"Bearer {github_token}"})
    return options, recorder


def _configure_scan_options(arguments: argparse.Namespace, github_token: str):
    offline = arguments.offline or bool(arguments.offline_bundle)
    if offline and arguments.upload:
        raise OfflineBundleError(
            "Offline mode cannot upload scan results; transfer the report through an approved channel."
        )
    if offline and arguments.export_offline_bundle:
        raise OfflineBundleError("--export-offline-bundle requires an online refresh scan.")
    if offline:
        return _offline_scan_options(arguments), None
    return _online_scan_options(arguments, github_token)


def _repository_scan_options(arguments: argparse.Namespace) -> dict[str, Any]:
    options: dict[str, Any] = {}
    mendix_model = arguments.mendix_model or os.environ.get("SECGUARD_MENDIX_MODEL", "")
    if mendix_model:
        options["mendix_model"] = Path(mendix_model).resolve()
    mendix_diagnostics = os.environ.get("SECGUARD_MENDIX_DIAGNOSTICS", "")
    if mendix_diagnostics:
        options["mendix_diagnostics"] = Path(mendix_diagnostics).resolve()
    _configure_secret_history(arguments, options)
    options["exclude_paths"] = tuple(arguments.exclude_path)
    options["test_path_patterns"] = tuple(arguments.test_path_pattern)
    if not arguments.no_progress:
        options["progress_callback"] = lambda message: print(
            f"SecGuard: {message}", file=sys.stderr, flush=True
        )
    return options


def _execute_scan(root: Path, arguments: argparse.Namespace, options, recorder) -> int:
    print(f"SecGuard: scanning {root} with bounded metadata lookups.", flush=True)
    try:
        report = scan_repository(root, _repository_metadata(arguments, root), **options)
    except RepositoryScanLimitError as error:
        print(f"Repository scan failed: {error}", file=sys.stderr)
        return 2
    except RepositoryConfigError as error:
        print(f"Repository configuration error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("SecGuard scan cancelled; no report was uploaded.", file=sys.stderr)
        return 130
    if recorder is not None:
        recorder.write(arguments.export_offline_bundle, arguments.offline_source)
        print(f"Offline metadata bundle written to {arguments.export_offline_bundle}.")
    _write_scan_outputs(arguments, report)
    _print_scan_summary(report, report["health"]["overall"], report["summary"]["severity_counts"])
    if arguments.upload:
        result = upload(report, arguments.upload, os.environ.get("SECGUARD_API_TOKEN", ""))
        print(f"Uploaded as application {result.get('application_id')}.")
    if _should_fail(report, arguments.fail_on):
        print(f"Failing: findings at or above '{arguments.fail_on}'.", file=sys.stderr)
        return 1
    return 0


def command_scan(arguments: argparse.Namespace) -> int:
    root = Path(arguments.path).resolve()
    token = os.environ.get(arguments.github_token_env, "") if arguments.github_token_env else ""
    try:
        options, recorder = _configure_scan_options(arguments, token)
    except OfflineBundleError as error:
        print(f"Offline scan configuration error: {error}", file=sys.stderr)
        return 2
    options.update(_repository_scan_options(arguments))
    return _execute_scan(root, arguments, options, recorder)


def _repository_metadata(
    arguments: argparse.Namespace,
    root: Path,
) -> dict[str, str]:
    repository = {
        "name": arguments.name or os.environ.get("GITHUB_REPOSITORY") or root.name,
        "commit": arguments.commit or os.environ.get("GITHUB_SHA", ""),
        "ref": arguments.ref or os.environ.get("GITHUB_REF", ""),
        "provider": "github" if os.environ.get("GITHUB_ACTIONS") or arguments.name else "local",
        "trigger": os.environ.get("GITHUB_EVENT_NAME", "manual"),
    }
    application_name = _application_name(arguments)
    if application_name:
        repository["application_name"] = application_name
    url = _repository_url()
    if url:
        repository["url"] = url
    return repository


def _application_name(arguments: argparse.Namespace) -> str:
    value = arguments.application_name or os.environ.get("SECGUARD_APPLICATION_NAME", "")
    if not value.strip():
        return ""
    problem = application_names.name_problem(value)
    if problem:
        raise SystemExit(f"--application-name: {problem}")
    return application_names.normalise(value)


def _repository_url() -> str:
    server_url = os.environ.get("GITHUB_SERVER_URL")
    repository_name = os.environ.get("GITHUB_REPOSITORY")
    return f"{server_url}/{repository_name}" if server_url and repository_name else ""


def _write_scan_outputs(
    arguments: argparse.Namespace,
    report: dict[str, Any],
) -> None:
    outputs = (
        (arguments.output, report),
        (arguments.sarif, to_sarif(report) if arguments.sarif else None),
        (arguments.cyclonedx, cyclonedx(report) if arguments.cyclonedx else None),
        (arguments.spdx, spdx(report) if arguments.spdx else None),
    )
    for path, document in outputs:
        if path:
            _write(path, document)


def _print_scan_summary(
    report: dict[str, Any],
    health: dict[str, Any],
    counts: dict[str, int],
) -> None:
    print(
        f"SecGuard: health {health['grade']} ({health['score']}/100), "
        f"{report['statistics']['dependencies']} dependencies, "
        f"{counts['critical']} critical / {counts['high']} high / {counts['medium']} medium findings, "
        f"{len(report['quality']['findings'])} maintainability findings."
    )
    for project in (report.get("mendix") or {}).get("projects", []):
        print(
            f"Mendix {project['path']}: {project['findings']} model findings."
            if project["analyzed"]
            else f"Mendix {project['path']}: not analysed. {project['reason']}"
        )


def _should_fail(report: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(
        SEVERITY_RANK.get(finding["severity"], 0) >= threshold
        for finding in report["findings"]
    )


def command_review(arguments: argparse.Namespace) -> int:
    token = os.environ.get(arguments.token_env, "")
    repository = arguments.repository or os.environ.get("GITHUB_REPOSITORY", "")
    number, commit = _review_coordinates(arguments)

    if not (token and repository and number and commit):
        print("Not a pull request run (or no token); skipping review.")
        return 0

    report = json.loads(Path(arguments.report).read_text(encoding="utf-8"))

    client = GitHubClient(token)

    try:
        changed = client.changed_lines(repository, int(number))
        comments, body = build_review(report, changed, Path(arguments.root), arguments.min_severity)
        client.post_review(repository, int(number), commit, body, comments)
    except requests.HTTPError as exc:
        # Pull requests from forks get a read-only token.
        print(f"Could not post the review: {exc}", file=sys.stderr)
        return 0

    print(f"Posted a review with {len(comments)} inline comments.")

    return 0


def _review_coordinates(
    arguments: argparse.Namespace,
) -> tuple[Any, str]:
    number = arguments.pull
    commit = arguments.commit
    event_path = os.environ.get("GITHUB_EVENT_PATH")

    if event_path and Path(event_path).is_file() and (not number or not commit):
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        pull = event.get("pull_request") or {}
        number = number or pull.get("number")
        commit = commit or (pull.get("head") or {}).get("sha", "")
    return number, commit


def command_ide(arguments: argparse.Namespace) -> int:
    return serve_ide(Path(arguments.path).resolve())


def command_lsp(arguments: argparse.Namespace) -> int:
    """Run the experimental local-only Language Server Protocol adapter."""
    return serve_lsp(Path(arguments.root))




def command_mendix_projects(arguments: argparse.Namespace) -> int:
    root = Path(arguments.path).resolve()
    try:
        config = load_config(root)
    except RepositoryConfigError as error:
        print(f"Repository configuration error: {error}", file=sys.stderr)
        return 2
    for project in find_projects(root, config["scan"]["exclude_paths"]):
        print(project)
    return 0


def _gate_policy(arguments: argparse.Namespace, base: dict[str, Any]) -> dict[str, Any]:
    if arguments.policy_source != "baseline":
        return load_config(Path(arguments.root))["gate"]
    policy = (base.get("configuration") or {}).get("gate")
    if not isinstance(policy, dict):
        raise RepositoryConfigError(
            "baseline report has no validated secguard.yml policy; cannot safely evaluate a pull request."
        )
    return validate_config({"gate": policy})["gate"]


def _gate_thresholds(arguments: argparse.Namespace, policy: dict[str, Any]):
    objectives = dict(policy["objectives"])
    for name in CATALOGUE:
        override = getattr(arguments, name)
        if override is not None:
            objectives[name] = override
    severity = arguments.new_severity or policy["new_severity"]
    rating_drop = arguments.max_rating_drop
    if rating_drop is None:
        rating_drop = policy["max_rating_drop"]
    licenses = arguments.fail_on_license_violations
    if licenses is None:
        licenses = policy["fail_on_license_violations"]
    licenses = licenses or os.environ.get("SECGUARD_FAIL_ON_LICENSE_VIOLATIONS", "").lower() == "true"
    return objectives, severity, rating_drop, licenses


def _write_gate_summary(arguments: argparse.Namespace, text: str) -> None:
    summary = arguments.summary or os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(text)


def command_gate(arguments: argparse.Namespace) -> int:
    head = json.loads(Path(arguments.report).read_text(encoding="utf-8"))
    base = json.loads(Path(arguments.baseline).read_text(encoding="utf-8"))
    try:
        policy = _gate_policy(arguments, base)
    except RepositoryConfigError as error:
        print(f"Repository configuration error: {error}", file=sys.stderr)
        return 2
    objectives, severity, rating_drop, licenses = _gate_thresholds(arguments, policy)
    result = gate(head, base, objectives, severity, rating_drop, licenses)
    text = gate_markdown(result, head)
    print(text)
    _write_gate_summary(arguments, text)
    return 0 if result["passed"] else 1

def _optional_number(value: str) -> float | None:
    return float(value) if value.strip() else None


def _add_gate_parser(commands: Any) -> None:
    gate_parser = commands.add_parser("gate", help="Fail when a pull request makes the application worse than its base.")
    gate_parser.add_argument("--report", default="secguard-report.json", help="Scan of the pull request.")
    gate_parser.add_argument("--baseline", required=True, help="Scan of the pull request's base commit.")
    gate_parser.add_argument("--root", default=".", help="Repository root containing secguard.yml.")
    gate_parser.add_argument("--policy-source", choices=["working-tree", "baseline"], default="working-tree", help="Use current config for local evaluation or the target-branch config for a pull-request gate.")
    gate_parser.add_argument("--new-severity", default=None, choices=["none", *SEVERITY_RANK], help="Override secguard.yml gate.new_severity.")
    gate_parser.add_argument("--max-rating-drop", type=float, default=None, help="Override secguard.yml gate.max_rating_drop.")
    gate_parser.add_argument(
        "--fail-on-license-violations",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Override secguard.yml gate.fail_on_license_violations.",
    )
    for name in CATALOGUE:
        gate_parser.add_argument(f"--{name.replace('_', '-')}", dest=name, type=_optional_number, default=None, help=f"Objective: {CATALOGUE[name][0].lower()}.")
    gate_parser.add_argument("--summary", default="", help="Append the result to this file; defaults to $GITHUB_STEP_SUMMARY.")
    gate_parser.set_defaults(handler=command_gate)


def _add_scan_parser(commands: Any) -> None:
    scan = commands.add_parser("scan", help="Scan a checked-out repository.")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--name", default="", help="owner/repo; defaults to $GITHUB_REPOSITORY.")
    scan.add_argument("--application-name", default="", help="Name shown in SecGuard; defaults to $SECGUARD_APPLICATION_NAME, then the repository name.")
    scan.add_argument("--commit", default="")
    scan.add_argument("--ref", default="")
    scan.add_argument("--output", default="secguard-report.json")
    scan.add_argument("--sarif", default="")
    scan.add_argument("--cyclonedx", default="")
    scan.add_argument("--spdx", default="")
    scan.add_argument("--offline", action="store_true", help="Disable all external metadata lookups; use --offline-bundle to load verified local snapshots.")
    scan.add_argument("--offline-bundle", default="", help="Checksum-verified local metadata bundle; implies --offline.")
    scan.add_argument("--offline-max-age-days", type=int, default=30, help="Maximum bundle age before coverage is marked stale (default: 30).")
    scan.add_argument("--export-offline-bundle", default="", help="Record successful online registry/advisory responses into a checksum-verified bundle for transfer to an air-gapped environment.")
    scan.add_argument("--offline-source", default="OSV and package registries", help="Provenance label for a refreshed offline bundle.")
    scan.add_argument("--exclude-path", action="append", default=[], help="Exclude repository-relative directories from inventory; repeat as needed.")
    scan.add_argument("--test-path-pattern", action="append", default=[], help="Exclude matching repository-relative paths from complexity hotspots; repeat as needed.")
    history = scan.add_mutually_exclusive_group()
    history.add_argument("--history", action="store_true", help="Opt in to bounded git-history secret scanning.")
    history.add_argument("--no-history", action="store_true", help="Disable git-history secret scanning.")
    scan.add_argument("--github-token-env", default="GITHUB_TOKEN", help="Env var with a token for upstream repository activity.")
    scan.add_argument("--upload", default="", help="SecGuard server URL to upload the report to.")
    scan.add_argument("--mendix-model", default="", help="Mendix dump-mpr JSON export, or a directory of <project>.mpr.json exports; defaults to $SECGUARD_MENDIX_MODEL.")
    scan.add_argument("--no-progress", action="store_true", help="Disable scan progress messages on stderr.")
    scan.add_argument("--fail-on", default="none", choices=["none", *SEVERITY_RANK])
    scan.set_defaults(handler=command_scan)


def _add_workspace_parsers(commands: Any) -> None:
    ide = commands.add_parser("ide", help="Run the experimental SecGuard Language Server Protocol adapter over stdio.")
    ide.add_argument("path", nargs="?", default=".", help="Workspace root to scan locally.")
    ide.set_defaults(handler=command_ide)
    projects = commands.add_parser("mendix-projects", help="List the Mendix projects (.mpr) the scan analyses.")
    projects.add_argument("path", nargs="?", default=".")
    projects.set_defaults(handler=command_mendix_projects)
    lsp = commands.add_parser("lsp", help="Run the experimental local LSP server over stdio.")
    lsp.add_argument("--root", default=".", help="Local repository root to scan.")
    lsp.set_defaults(handler=command_lsp)


def _add_review_parser(commands: Any) -> None:
    review = commands.add_parser("review", help="Post inline pull-request review comments.")
    review.add_argument("--report", default="secguard-report.json")
    review.add_argument("--root", default=".")
    review.add_argument("--repository", default="")
    review.add_argument("--pull", type=int, default=0)
    review.add_argument("--commit", default="")
    review.add_argument("--token-env", default="GITHUB_TOKEN")
    review.add_argument("--min-severity", default="low", choices=list(SEVERITY_RANK))
    review.set_defaults(handler=command_review)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secguard")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    _add_scan_parser(commands)
    _add_workspace_parsers(commands)
    _add_review_parser(commands)
    _add_gate_parser(commands)
    arguments = parser.parse_args(argv)
    return arguments.handler(arguments)

if __name__ == "__main__":
    raise SystemExit(main())
