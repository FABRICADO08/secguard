"""Offline tests for bounded Mendix MxBuild export execution."""

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.platforms.mendix.mxbuild import (
    diagnostic_summary,
    run_mxbuild_export,
)


def _runner_with_output(return_code: int):
    def run(command, *, stdout, stderr, timeout, check):
        assert command == ["mx", "dump-mpr", "Customer.mpr"]
        assert timeout == 17
        assert check is False
        stdout.write(b"exported model\n")
        stderr.write(b"mxbuild diagnostic\n")
        return SimpleNamespace(returncode=return_code)

    return run


def test_mxbuild_export_success_captures_output_and_completes(tmp_path):
    stdout = tmp_path / "export.out"
    stderr = tmp_path / "export.err"

    result = run_mxbuild_export(
        ["mx", "dump-mpr", "Customer.mpr"],
        stdout,
        stderr,
        timeout_seconds=17,
        runner=_runner_with_output(0),
    )

    assert result.status == "analysis_completed"
    assert result.exit_code == 0
    assert "exported model" in stdout.read_text(encoding="utf-8")
    assert "mxbuild diagnostic" in stderr.read_text(encoding="utf-8")


def test_mxbuild_nonzero_exit_is_a_failed_export_not_a_clean_scan(tmp_path):
    result = run_mxbuild_export(
        ["mx", "dump-mpr", "Customer.mpr"],
        tmp_path / "export.out",
        tmp_path / "export.err",
        timeout_seconds=17,
        runner=_runner_with_output(9),
    )

    assert result.status == "build_failed"
    assert result.exit_code == 9
    assert "mxbuild diagnostic" in result.diagnostic


def test_mxbuild_timeout_is_distinct_and_returns_bounded_failure_code(tmp_path):
    def timeout(*_args, stdout, stderr, timeout, check):
        stdout.write(b"partial export")
        stderr.write(b"export hung")
        raise subprocess.TimeoutExpired("mx dump-mpr", timeout)

    result = run_mxbuild_export(
        ["mx", "dump-mpr", "Customer.mpr"],
        tmp_path / "export.out",
        tmp_path / "export.err",
        timeout_seconds=17,
        runner=timeout,
    )

    assert result.status == "build_timeout"
    assert result.exit_code == 124
    assert "export hung" in result.diagnostic


def test_mxbuild_start_failure_is_not_reported_as_success(tmp_path):
    def missing(*_args, **_kwargs):
        raise FileNotFoundError("MxBuild executable unavailable")

    result = run_mxbuild_export(
        ["missing-mx", "dump-mpr", "Customer.mpr"],
        tmp_path / "export.out",
        tmp_path / "export.err",
        runner=missing,
    )

    assert result.status == "tool_unavailable"
    assert result.exit_code == 127
    assert "unavailable" in result.diagnostic
    assert "unavailable" in (tmp_path / "export.err").read_text(encoding="utf-8")


def test_diagnostic_summary_is_single_line_printable_and_bounded(tmp_path):
    stderr = tmp_path / "export.err"
    stdout = tmp_path / "export.out"
    stderr.write_text(
        "old diagnostic\n" + ("last\x01 diagnostic " * 400),
        encoding="utf-8",
    )
    stdout.write_text("model export", encoding="utf-8")

    summary = diagnostic_summary(stderr, stdout, max_chars=120, max_lines=2)

    assert len(summary) <= 120
    assert "\x01" not in summary
    assert "\n" not in summary
    assert "stdout: model export" in summary


@pytest.mark.parametrize("command,timeout", [([], 300), (["mx"], 0), (["mx"], -1)])
def test_mxbuild_rejects_empty_commands_and_nonpositive_timeouts(
    tmp_path, command, timeout
):
    with pytest.raises(ValueError):
        run_mxbuild_export(
            command,
            tmp_path / "export.out",
            tmp_path / "export.err",
            timeout_seconds=timeout,
        )


def test_action_uses_the_tested_bounded_export_helper():
    root = Path(__file__).resolve().parents[1]
    action = (root / "action.yml").read_text(encoding="utf-8")

    assert "backend.platforms.mendix.mxbuild import run_mxbuild_export" in action
    assert "timeout_seconds=300" in action
    assert 'state=build_timeout' in action

def test_diagnostic_summary_reads_only_a_bounded_tail_of_large_exports(tmp_path):
    stderr = tmp_path / "export.err"
    stdout = tmp_path / "export.out"
    stdout.write_bytes((b"old model export line\\n" * 20000) + b"latest export line\\n")
    stderr.write_text("last error line", encoding="utf-8")

    summary = diagnostic_summary(stderr, stdout, max_chars=160, max_lines=2)

    assert len(summary) <= 160
    assert "latest export line" in summary
    assert "old model export line" not in summary
