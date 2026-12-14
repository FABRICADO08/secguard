import sqlite3
from pathlib import Path

from backend.platforms.mendix.detector import (
    detect_mendix_inputs,
    is_supported_studio_pro,
    studio_pro_version,
)


def _mpr(path: Path, version: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE _MetaData (_ProductVersion TEXT)")
        connection.execute("INSERT INTO _MetaData VALUES (?)", (version,))
    return path


def test_supported_studio_pro_floor_is_10_0_0():
    assert is_supported_studio_pro("10.0.0.9976")
    assert is_supported_studio_pro("11.16.0")
    assert not is_supported_studio_pro("9.24.0")
    assert not is_supported_studio_pro("unknown")
    assert studio_pro_version("10.24.1.74050") == (10, 24, 1)
    assert studio_pro_version("not-a-version") is None


def test_detector_finds_nested_projects_and_reads_versions(tmp_path):
    _mpr(tmp_path / "Finance" / "Finance.mpr", "10.0.0.9976")
    _mpr(tmp_path / "Platform" / "Platform.mpr", "9.24.0")

    results = detect_mendix_inputs(tmp_path)

    assert [item.path for item in results] == [
        "Finance/Finance.mpr",
        "Platform/Platform.mpr",
    ]
    assert results[0].status == "supported"
    assert results[0].version == "10.0.0.9976"
    assert results[1].status == "unsupported_version"
    assert "10.0.0" in results[1].reason


def test_detector_skips_generated_and_excluded_directories(tmp_path):
    _mpr(tmp_path / "src" / "App.mpr", "10.24.1.74050")
    _mpr(tmp_path / ".git" / "mirror.mpr", "10.24.1.74050")
    _mpr(tmp_path / "vendor" / "third-party.mpr", "10.24.1.74050")
    _mpr(tmp_path / "generated" / "model.mpr", "10.24.1.74050")

    results = detect_mendix_inputs(tmp_path, ("generated",))

    assert [item.path for item in results] == ["src/App.mpr"]


def test_detector_accepts_single_mpr_path_and_json_exports(tmp_path):
    project = _mpr(tmp_path / "Customer.mpr", "11.16.0")
    assert detect_mendix_inputs(project)[0].status == "supported"

    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "Customer.mpr.json").write_text("{}", encoding="utf-8")
    (exports / "dump-mpr.json").write_text("{}", encoding="utf-8")

    detected = detect_mendix_inputs(exports)
    assert [item.path for item in detected] == [
        "Customer.mpr.json",
        "dump-mpr.json",
    ]
    assert all(item.input_type == "dump_mpr_json" for item in detected)


def test_detector_reports_unreadable_project_version_without_calling_it_supported(tmp_path):
    broken = tmp_path / "Broken.mpr"
    broken.write_bytes(b"not a sqlite database")

    [result] = detect_mendix_inputs(broken)

    assert result.status == "version_unavailable"
    assert result.supported is False
    assert "could not be read" in result.reason
