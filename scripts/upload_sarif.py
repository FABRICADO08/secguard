#!/usr/bin/env python3
"""Upload one or more SARIF files with a dedicated GitHub reporting token."""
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


def _retry_delay(headers, attempt: int) -> float:
    retry_after = headers.get("Retry-After")
    if retry_after:
        try:
            return max(1.0, float(retry_after))
        except ValueError:
            pass
    reset = headers.get("X-RateLimit-Reset")
    if reset:
        try:
            return max(1.0, float(reset) - time.time() + 1.0)
        except ValueError:
            pass
    return min(60.0, 2.0 ** attempt)


def _is_rate_limited(status: int, headers, body: str) -> bool:
    if status == 429:
        return True
    if status != 403:
        return False
    return (
        headers.get("X-RateLimit-Remaining") == "0"
        or "rate limit" in body.lower()
        or "secondary rate" in body.lower()
    )


def upload(path: Path, token: str, repository: str, commit_sha: str, ref: str) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    runs = document.get("runs") or []
    tool_name = "SecGuard"
    if runs:
        tool_name = ((runs[0].get("tool") or {}).get("driver") or {}).get("name") or tool_name
    encoded = base64.b64encode(gzip.compress(path.read_bytes())).decode("ascii")
    payload = json.dumps({
        "commit_sha": commit_sha,
        "ref": ref,
        "sarif": encoded,
        "tool_name": tool_name,
        "checkout_uri": f"https://github.com/{repository}",
    }).encode("utf-8")
    request = Request(
        f"https://api.github.com/repos/{repository}/code-scanning/sarifs",
        data=payload,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="POST",
    )
    for attempt in range(5):
        try:
            with urlopen(request, timeout=30) as response:
                result = json.load(response)
                print(f"Uploaded {path.name} ({tool_name}); processing id: {result.get('id', 'accepted')}")
                return
        except HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            if _is_rate_limited(error.code, error.headers, body) and attempt < 4:
                delay = _retry_delay(error.headers, attempt)
                print(f"GitHub rate limit while uploading {path.name}; retrying in {delay:.0f}s.", file=sys.stderr)
                time.sleep(delay)
                continue
            raise RuntimeError(f"GitHub SARIF upload failed for {path.name}: HTTP {error.code}: {body[:500]}") from error
        except URLError as error:
            if attempt < 4:
                delay = min(60.0, 2.0 ** attempt)
                print(f"Network error uploading {path.name}; retrying in {delay:.0f}s.", file=sys.stderr)
                time.sleep(delay)
                continue
            raise RuntimeError(f"GitHub SARIF upload failed for {path.name}: {error.reason}") from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sarif", nargs="+", required=True, help="SARIF file paths")
    args = parser.parse_args()
    token = os.environ.get("SECGUARD_REPORTING_TOKEN", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    commit_sha = os.environ.get("GITHUB_SHA", "").strip()
    ref = os.environ.get("GITHUB_REF", "").strip()
    if not token:
        parser.error("SECGUARD_REPORTING_TOKEN is missing; configure the repository Actions secret.")
    if not all((repository, commit_sha, ref)):
        parser.error("GITHUB_REPOSITORY, GITHUB_SHA and GITHUB_REF must be set by GitHub Actions.")
    paths = [Path(item) for item in args.sarif]
    missing = [str(path) for path in paths if not path.is_file()]
    if missing:
        parser.error("SARIF file(s) not found: " + ", ".join(missing))
    for path in paths:
        upload(path, token, repository, commit_sha, ref)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
