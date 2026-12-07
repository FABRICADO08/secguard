"""Safe, optional MxBuild process adapter with explicit diagnostic states.

The adapter never invokes a shell and never treats a missing or failed build as
a successful model analysis. Callers provide the project-specific build args.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence


_VERSION = re.compile(r"(?<!\\d)(\\d+\\.\\d+(?:\\.\\d+){0,2})(?!\\d)")
_ALLOWED_STATUSES = {
    "tool_unavailable",
    "unsupported_version",
    "build_timeout",
    "build_failed",
    "invalid_export",
    "analysis_partial",
    "analysis_completed",
}


@dataclass(frozen=True)
class MxBuildResult:
    """Bounded, serializable outcome of one MxBuild invocation."""

    status: str
    executable: str = ""
    version: str = ""
    exit_code: int | None = None
    log_excerpt: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _excerpt(*parts: str, limit: int = 2000) -> str:
    text = "\n".join(part.strip() for part in parts if part and part.strip())
    return text[-limit:]


def _resolve_executable(executable: str) -> str | None:
    candidate = shutil.which(executable)
    if candidate:
        return candidate
    path = Path(executable).expanduser()
    if path.is_file():
        return str(path.resolve())
    return None


def _run(
    command: Sequence[str],
    *,
    cwd: str | Path | None,
    timeout_seconds: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        cwd=str(cwd) if cwd else None,
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout_seconds,
    )


def run_mxbuild(
    executable: str = "MxBuild",
    arguments: Sequence[str] = (),
    *,
    cwd: str | Path | None = None,
    timeout_seconds: float = 300,
    supported_versions: Sequence[str] = (),
    version_arguments: Sequence[str] = ("--version",),
) -> MxBuildResult:
    """Run MxBuild with bounded time/output and categorized failure states.

    An empty supported_versions list means version policy is not configured:
    the detected version is reported but not guessed to be supported.
    """
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero.")

    resolved = _resolve_executable(executable)
    if not resolved:
        return MxBuildResult(status="tool_unavailable", executable=executable)

    try:
        version_run = _run(
            [resolved, *version_arguments],
            cwd=cwd,
            timeout_seconds=min(timeout_seconds, 30),
        )
    except subprocess.TimeoutExpired as exc:
        return MxBuildResult(
            status="build_timeout",
            executable=resolved,
            log_excerpt=_excerpt(str(exc.stdout or ""), str(exc.stderr or "")),
        )
    except OSError as exc:
        return MxBuildResult(
            status="tool_unavailable",
            executable=resolved,
            log_excerpt=_excerpt(str(exc)),
        )

    version_output = _excerpt(version_run.stdout, version_run.stderr)
    match = _VERSION.search(version_output)
    version = match.group(1) if match else ""
    if version_run.returncode != 0 or not version:
        return MxBuildResult(
            status="unsupported_version",
            executable=resolved,
            exit_code=version_run.returncode,
            log_excerpt=version_output or "MxBuild version could not be determined.",
        )
    if supported_versions and version not in set(supported_versions):
        return MxBuildResult(
            status="unsupported_version",
            executable=resolved,
            version=version,
            exit_code=version_run.returncode,
            log_excerpt=version_output,
        )

    try:
        build_run = _run(
            [resolved, *arguments],
            cwd=cwd,
            timeout_seconds=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        return MxBuildResult(
            status="build_timeout",
            executable=resolved,
            version=version,
            log_excerpt=_excerpt(str(exc.stdout or ""), str(exc.stderr or "")),
        )
    except OSError as exc:
        return MxBuildResult(
            status="build_failed",
            executable=resolved,
            version=version,
            log_excerpt=_excerpt(str(exc)),
        )

    status = "analysis_completed" if build_run.returncode == 0 else "build_failed"
    return MxBuildResult(
        status=status,
        executable=resolved,
        version=version,
        exit_code=build_run.returncode,
        log_excerpt=_excerpt(build_run.stdout, build_run.stderr),
    )


__all__ = ["MxBuildResult", "run_mxbuild"]
