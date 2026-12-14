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


_VERSION = re.compile(r"(?<!\d)(\d+\.\d+(?:\.\d+){0,2})(?!\d)")
_ALLOWED_STATUSES = {
    "tool_unavailable",
    "unsupported_version",
    "build_timeout",
    "build_failed",
    "invalid_export",
    "analysis_partial",
    "build_succeeded",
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


def _version_error(
    status: str, resolved: str, message: str, *, exit_code: int | None = None
) -> MxBuildResult:
    return MxBuildResult(
        status=status,
        executable=resolved,
        exit_code=exit_code,
        log_excerpt=_excerpt(message),
    )


def _version_from_output(output: str) -> str:
    match = _VERSION.search(output)
    return match.group(1) if match else ""


def _validate_version(
    version: str,
    output: str,
    exit_code: int,
    resolved: str,
    supported_versions: Sequence[str],
) -> tuple[str, MxBuildResult | None]:
    if exit_code != 0 or not version:
        message = output or "MxBuild version could not be determined."
        return "", _version_error(
            "unsupported_version", resolved, message, exit_code=exit_code
        )
    if supported_versions and version not in set(supported_versions):
        return "", MxBuildResult(
            status="unsupported_version",
            executable=resolved,
            version=version,
            exit_code=exit_code,
            log_excerpt=output,
        )
    return version, None


def _version_result(
    resolved: str,
    *,
    cwd: str | Path | None,
    timeout_seconds: float,
    version_arguments: Sequence[str],
    supported_versions: Sequence[str],
) -> tuple[str, MxBuildResult | None]:
    try:
        result = _run(
            [resolved, *version_arguments],
            cwd=cwd,
            timeout_seconds=min(timeout_seconds, 30),
        )
    except subprocess.TimeoutExpired as exc:
        message = _excerpt(str(exc.stdout or ""), str(exc.stderr or ""))
        return "", _version_error("build_timeout", resolved, message)
    except OSError as exc:
        return "", _version_error("tool_unavailable", resolved, str(exc))
    output = _excerpt(result.stdout, result.stderr)
    version = _version_from_output(output)
    return _validate_version(
        version, output, result.returncode, resolved, supported_versions
    )


def _build_result(
    resolved: str,
    version: str,
    arguments: Sequence[str],
    *,
    cwd: str | Path | None,
    timeout_seconds: float,
) -> MxBuildResult:
    try:
        result = _run(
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
    status = "build_succeeded" if result.returncode == 0 else "build_failed"
    return MxBuildResult(
        status=status,
        executable=resolved,
        version=version,
        exit_code=result.returncode,
        log_excerpt=_excerpt(result.stdout, result.stderr),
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
    """Run MxBuild with bounded time/output and categorized failure states."""
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero.")
    resolved = _resolve_executable(executable)
    if not resolved:
        return MxBuildResult(status="tool_unavailable", executable=executable)
    version, failure = _version_result(
        resolved,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        version_arguments=version_arguments,
        supported_versions=supported_versions,
    )
    if failure is not None:
        return failure
    return _build_result(
        resolved,
        version,
        arguments,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
    )


@dataclass(frozen=True)
class MxBuildExportResult:
    """Result of streaming one dump-mpr export to bounded temporary files."""

    status: str
    exit_code: int
    diagnostic: str


def _read_diagnostic_tail(filename: str | Path, max_lines: int) -> str:
    path = Path(filename)
    try:
        with path.open("rb") as stream:
            stream.seek(0, 2)
            size = stream.tell()
            offset = max(0, size - 65536)
            stream.seek(offset)
            tail = stream.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = re.split(r"\r\n|\n|\\n", tail)
    excerpt = " | ".join(
        line.strip() for line in lines[-max_lines:] if line.strip()
    )
    return "".join(char if char.isprintable() else " " for char in excerpt)


def _bounded_diagnostic_sections(
    sections: list[tuple[str, str]],
    max_chars: int,
) -> str:
    if not sections:
        return "MxBuild produced no stdout or stderr output."
    separator_budget = 3 * (len(sections) - 1)
    section_budget = max(1, (max_chars - separator_budget) // len(sections))
    formatted = []
    for label, excerpt in sections:
        prefix = f"{label}: "
        excerpt_budget = max(0, section_budget - len(prefix))
        suffix = excerpt[-excerpt_budget:] if excerpt_budget else ""
        formatted.append(prefix[:section_budget] + suffix)
    return " ; ".join(formatted)[:max_chars]


def diagnostic_summary(
    stderr_path: str | Path,
    stdout_path: str | Path,
    *,
    max_chars: int = 2000,
    max_lines: int = 20,
) -> str:
    """Produce a printable, bounded summary from the end of both output files."""
    sections = [
        (label, _read_diagnostic_tail(filename, max_lines))
        for label, filename in (("stderr", stderr_path), ("stdout", stdout_path))
    ]
    return _bounded_diagnostic_sections(
        [(label, excerpt) for label, excerpt in sections if excerpt],
        max_chars,
    )


def _validate_export_request(command: Sequence[str], timeout_seconds: int) -> None:
    if not command:
        raise ValueError("MxBuild command must not be empty.")
    if timeout_seconds <= 0:
        raise ValueError("MxBuild timeout must be positive.")


def _prepare_export_paths(
    stdout_path: str | Path,
    stderr_path: str | Path,
) -> tuple[Path, Path]:
    output = Path(stdout_path)
    errors = Path(stderr_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    errors.parent.mkdir(parents=True, exist_ok=True)
    return output, errors


def _mxbuild_timeout_result(errors: Path, output: Path) -> MxBuildExportResult:
    return MxBuildExportResult(
        status="build_timeout",
        exit_code=124,
        diagnostic=diagnostic_summary(errors, output),
    )


def _mxbuild_unavailable_result(
    error: OSError,
    errors: Path,
    output: Path,
) -> MxBuildExportResult:
    message = "".join(char if char.isprintable() else " " for char in str(error))
    message = message[:500] or "MxBuild could not be started."
    try:
        errors.write_text(message, encoding="utf-8")
    except OSError:
        pass
    return MxBuildExportResult(
        status="tool_unavailable",
        exit_code=127,
        diagnostic=diagnostic_summary(errors, output),
    )


def _mxbuild_exit_result(
    exit_code: int,
    errors: Path,
    output: Path,
) -> MxBuildExportResult:
    return MxBuildExportResult(
        status="analysis_completed" if exit_code == 0 else "build_failed",
        exit_code=exit_code,
        diagnostic=diagnostic_summary(errors, output),
    )


def _execute_mxbuild_export(
    command: Sequence[str],
    output: Path,
    errors: Path,
    timeout_seconds: int,
    runner,
) -> MxBuildExportResult:
    execute = runner or subprocess.run
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            completed = execute(
                list(command),
                stdout=stdout,
                stderr=stderr,
                timeout=timeout_seconds,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return _mxbuild_timeout_result(errors, output)
    except OSError as error:
        return _mxbuild_unavailable_result(error, errors, output)
    return _mxbuild_exit_result(int(completed.returncode), errors, output)


def _validate_export_request(command: Sequence[str], timeout_seconds: int) -> list[str]:
    """Validate and materialize the MxBuild argv without invoking a shell."""
    if not command:
        raise ValueError("MxBuild command must not be empty.")
    if timeout_seconds <= 0:
        raise ValueError("MxBuild timeout must be positive.")
    return list(command)


def _export_paths(
    stdout_path: str | Path, stderr_path: str | Path
) -> tuple[Path, Path]:
    """Create parent directories for the streamed export and diagnostics."""
    output = Path(stdout_path)
    errors = Path(stderr_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    errors.parent.mkdir(parents=True, exist_ok=True)
    return output, errors


def _export_failure(
    status: str, exit_code: int, errors: Path, output: Path
) -> MxBuildExportResult:
    """Return a bounded failure result using the captured diagnostic tails."""
    return MxBuildExportResult(
        status=status,
        exit_code=exit_code,
        diagnostic=diagnostic_summary(errors, output),
    )


def _record_unstartable_tool(errors: Path, error: OSError) -> None:
    """Persist a sanitized, bounded message when MxBuild cannot be started."""
    message = "".join(char if char.isprintable() else " " for char in str(error))
    message = message[:500] or "MxBuild could not be started."
    try:
        errors.write_text(message, encoding="utf-8")
    except OSError:
        pass


def _execute_export(
    command: list[str],
    output: Path,
    errors: Path,
    timeout_seconds: int,
    runner,
) -> subprocess.CompletedProcess | MxBuildExportResult:
    """Run MxBuild and stream stdout/stderr to the supplied files."""
    execute = runner or subprocess.run
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            return execute(
                command,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout_seconds,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return _export_failure("build_timeout", 124, errors, output)
    except OSError as error:
        _record_unstartable_tool(errors, error)
        return _export_failure("tool_unavailable", 127, errors, output)


def _completed_export(
    completed: subprocess.CompletedProcess, errors: Path, output: Path
) -> MxBuildExportResult:
    """Translate the child-process exit code into an explicit scan state."""
    exit_code = int(completed.returncode)
    status = "analysis_completed" if exit_code == 0 else "build_failed"
    return MxBuildExportResult(
        status=status,
        exit_code=exit_code,
        diagnostic=diagnostic_summary(errors, output),
    )


def run_mxbuild_export(
    command: Sequence[str],
    stdout_path: str | Path,
    stderr_path: str | Path,
    *,
    timeout_seconds: int = 300,
    runner=None,
) -> MxBuildExportResult:
    """Stream full dump-mpr JSON to disk while bounding execution time."""
    argv = _validate_export_request(command, timeout_seconds)
    output, errors = _export_paths(stdout_path, stderr_path)
    result = _execute_export(argv, output, errors, timeout_seconds, runner)
    if isinstance(result, MxBuildExportResult):
        return result
    return _completed_export(result, errors, output)

__all__ = ["MxBuildResult", "run_mxbuild", "MxBuildExportResult", "diagnostic_summary", "run_mxbuild_export"]
