#!/usr/bin/env python3
"""Upload SARIF to GitHub Code Scanning using a separately scoped token.

GitHub's REST endpoint accepts gzip-compressed, base64-encoded SARIF. A
fine-grained token with Code scanning alerts: write permission avoids sharing
the Actions installation token's rate-limit bucket.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_VERSION = "2022-11-28"
MAX_ATTEMPTS = 5


def _retry_delay(headers, attempt: int) -> float:
    retry_after = headers.get("Retry-After")
    if retry_after:
        try:
            return max(1.0, min(float(retry_after), 120.0))
        except ValueError:
            pass
    reset = headers.get("X-RateLimit-Reset")
    remaining = headers.get("X-RateLimit-Remaining")
    if remaining == "0" and reset:
        try:
            return max(1.0, min(float(reset) - time.time() + 1.0, 120.0))
        except ValueError:
            pass
    return min(2 ** attempt, 30)


def upload_sarif(path: Path, token: str, repository: str, commit_sha: str, ref: str) -> str:
    if not token:
        raise RuntimeError(
            "SECGUARD_REPORTING_TOKEN is missing. Add a fine-grained GitHub token "
            "as a repository Actions secret with Code scanning alerts: write."
        )
    if "/" not in repository or not commit_sha or not ref:
        raise RuntimeError("GITHUB_REPOSITORY, GITHUB_SHA and GITHUB_REF are required.")

    raw = path.read_bytes()
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"SARIF file is not valid JSON: {path}") from error
    runs = document.get("runs") or []
    tool_name = "SecGuard"
    if runs:
        tool_name = ((runs[0].get("tool") or {}).get("driver") or {}).get("name") or tool_name

    compressed = gzip.compress(raw)
    body = {
        "commit_sha": commit_sha,
        "ref": ref,
        "sarif": base64.b64encode(compressed).decode("ascii"),
        "tool_name": tool_name,
        "checkout_uri": os.environ.get("GITHUB_WORKSPACE", ""),
    }
    owner, name = repository.split("/", 1)
    url = f"https://api.github.com/repos/{owner}/{name}/code-scanning/sarifs"
    payload = json.dumps(body).encode("utf-8")

    for attempt in range(MAX_ATTEMPTS):
        request = Request(
            url,
            data=payload,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": API_VERSION,
                "Content-Type": "application/json",
                "User-Agent": "SecGuard-SARIF-publisher",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=30) as response:
                result = json.loads(response.read().decode("utf-8"))
                upload_id = result.get("id", "accepted")
                print(f"SARIF accepted by GitHub Code Scanning (upload id: {upload_id}).")
                return str(upload_id)
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            retryable = error.code == 429 or error.code >= 500 or (
                error.code == 403
                and (
                    error.headers.get("X-RateLimit-Remaining") == "0"
                    or "rate limit" in detail.lower()
                )
            )
            if not retryable or attempt == MAX_ATTEMPTS - 1:
                raise RuntimeError(
                    f"GitHub SARIF upload failed with HTTP {error.code}: {detail}"
                ) from error
            delay = _retry_delay(error.headers, attempt)
            print(
                f"GitHub rate limit/service response HTTP {error.code}; "
                f"retrying in {delay:.0f}s (attempt {attempt + 2}/{MAX_ATTEMPTS}).",
                file=sys.stderr,
            )
            time.sleep(delay)
        except URLError as error:
            if attempt == MAX_ATTEMPTS - 1:
                raise RuntimeError(f"GitHub SARIF upload connection failed: {error}") from error
            delay = min(2 ** attempt, 30)
            print(f"GitHub connection error; retrying in {delay}s.", file=sys.stderr)
            time.sleep(delay)

    raise RuntimeError("GitHub SARIF upload exhausted its retry attempts.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif", required=True, type=Path)
    args = parser.parse_args()
    if not args.sarif.is_file():
        raise RuntimeError(f"SARIF file does not exist: {args.sarif}")
    upload_sarif(
        args.sarif,
        os.environ.get("SECGUARD_REPORTING_TOKEN", ""),
        os.environ.get("GITHUB_REPOSITORY", ""),
        os.environ.get("GITHUB_SHA", ""),
        os.environ.get("GITHUB_REF", ""),
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as error:
        print(f"::error::{error}", file=sys.stderr)
        raise SystemExit(1)
