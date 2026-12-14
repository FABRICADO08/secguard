from __future__ import annotations

import subprocess

import pytest

from backend.platforms.mendix import mxbuild


def test_missing_mxbuild_is_distinguished(monkeypatch):
    monkeypatch.setattr(mxbuild.shutil, "which", lambda _: None)
    result = mxbuild.run_mxbuild("MxBuild")
    assert result.status == "tool_unavailable"


def test_unsupported_version_is_distinguished(monkeypatch):
    monkeypatch.setattr(mxbuild, "_resolve_executable", lambda _: "/opt/MxBuild")
    monkeypatch.setattr(
        mxbuild,
        "_run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, "MxBuild version 10.24.1", ""
        ),
    )
    result = mxbuild.run_mxbuild(
        supported_versions=("10.23.0",),
    )
    assert result.status == "unsupported_version"
    assert result.version == "10.24.1"


def test_successful_build_reports_completed(monkeypatch):
    monkeypatch.setattr(mxbuild, "_resolve_executable", lambda _: "/opt/MxBuild")
    calls = iter([
        subprocess.CompletedProcess(["MxBuild", "--version"], 0, "MxBuild 10.24.1", ""),
        subprocess.CompletedProcess(["MxBuild", "project.mpr"], 0, "Build succeeded", ""),
    ])
    monkeypatch.setattr(mxbuild, "_run", lambda *args, **kwargs: next(calls))
    result = mxbuild.run_mxbuild(
        arguments=("project.mpr",),
        supported_versions=("10.24.1",),
    )
    assert result.status == "build_succeeded"
    assert result.exit_code == 0
    assert result.log_excerpt == "Build succeeded"


def test_nonzero_build_exit_is_not_clean(monkeypatch):
    monkeypatch.setattr(mxbuild, "_resolve_executable", lambda _: "/opt/MxBuild")
    calls = iter([
        subprocess.CompletedProcess(["MxBuild", "--version"], 0, "10.24.1", ""),
        subprocess.CompletedProcess(["MxBuild", "project.mpr"], 2, "", "compile error"),
    ])
    monkeypatch.setattr(mxbuild, "_run", lambda *args, **kwargs: next(calls))
    result = mxbuild.run_mxbuild(
        arguments=("project.mpr",),
        supported_versions=("10.24.1",),
    )
    assert result.status == "build_failed"
    assert result.exit_code == 2
    assert "compile error" in result.log_excerpt


def test_timeout_is_categorized(monkeypatch):
    monkeypatch.setattr(mxbuild, "_resolve_executable", lambda _: "/opt/MxBuild")
    monkeypatch.setattr(
        mxbuild,
        "_run",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            subprocess.TimeoutExpired(args[0], 1, output="still working")
        ),
    )
    result = mxbuild.run_mxbuild()
    assert result.status == "build_timeout"
    assert "still working" in result.log_excerpt


def test_invalid_timeout_is_rejected():
    with pytest.raises(ValueError):
        mxbuild.run_mxbuild(timeout_seconds=0)



@pytest.mark.parametrize(
    ("version_output", "expected"),
    [
        ("MxBuild version 10.24.1", "10.24.1"),
        ("MxBuild version 11.0.0", "11.0.0"),
        ("MxBuild version 11.0.0.123", "11.0.0.123"),
    ],
)
def test_mxbuild_version_parser_handles_supported_release_shapes(version_output, expected):
    assert mxbuild._version_from_output(version_output) == expected


def test_mxbuild_rejects_version_not_in_explicit_compatibility_matrix(monkeypatch):
    monkeypatch.setattr(mxbuild, "_resolve_executable", lambda _: "/opt/MxBuild")
    monkeypatch.setattr(
        mxbuild,
        "_run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, "MxBuild version 11.0.0", ""
        ),
    )

    result = mxbuild.run_mxbuild(supported_versions=("10.24.1",))

    assert result.status == "unsupported_version"
    assert result.version == "11.0.0"
