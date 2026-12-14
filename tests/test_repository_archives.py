import zipfile

from backend.repository.archives import read_mpk_text_members
from backend.repository.code_security import analyse_code_security


def _mpk(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)


def test_mpk_reader_scans_text_without_extracting_unsafe_paths(tmp_path):
    path = tmp_path / "Badge.mpk"
    _mpk(path, {
        "src/widget.js": "export function run(value) { eval(value); }",
        "../outside.js": "eval('bad')",
        "node_modules/ignored.js": "eval('ignored')",
        "images/icon.png": "not text",
    })

    members, coverage = read_mpk_text_members(path, "widgets/Badge.mpk")

    assert [(item.path, "eval(value)" in item.content) for item in members] == [
        ("widgets/Badge.mpk!/src/widget.js", True)
    ]
    assert coverage["archives_scanned"] == 1
    assert coverage["members_scanned"] == 1
    assert coverage["files_skipped"] == 2


def test_mpk_member_size_limit_is_reported(tmp_path, monkeypatch):
    import backend.repository.archives as archives

    monkeypatch.setattr(archives, "MAX_MPK_MEMBER_BYTES", 8)
    path = tmp_path / "Large.mpk"
    _mpk(path, {"src/widget.js": "const value = 123456789;"})

    members, coverage = read_mpk_text_members(path, "widgets/Large.mpk")

    assert members == []
    assert coverage["files_skipped"] == 1
    assert coverage["skipped_members"] == ["src/widget.js"]


def test_mpk_archive_javascript_reaches_repository_security_findings(tmp_path):
    widgets = tmp_path / "widgets"
    widgets.mkdir()
    path = widgets / "Badge.mpk"
    _mpk(path, {"src/widget.js": "export function run(value) { eval(value); }"})
    source_coverage = {}

    issues = analyse_code_security(tmp_path, source_coverage=source_coverage)

    assert [(issue.rule_id, issue.path) for issue in issues] == [
        ("REPO-SEC-003", "widgets/Badge.mpk!/src/widget.js")
    ]
    assert source_coverage["archives_scanned"] == 1
    assert source_coverage["archive_members_scanned"] == 1
    assert source_coverage["status"] == "completed"


def test_invalid_mpk_archive_is_not_reported_as_fully_scanned(tmp_path):
    path = tmp_path / "Broken.mpk"
    path.write_bytes(b"not a zip archive")
    source_coverage = {}

    assert analyse_code_security(tmp_path, source_coverage=source_coverage) == []
    assert source_coverage["archives_scanned"] == 1
    assert source_coverage["archive_errors"]
    assert source_coverage["status"] == "partial"



def test_mpk_symlink_and_compression_ratio_limits_are_reported(tmp_path, monkeypatch):
    import backend.repository.archives as archives

    monkeypatch.setattr(archives, "MAX_COMPRESSION_RATIO", 5)
    path = tmp_path / "Unsafe.mpk"
    symlink = zipfile.ZipInfo("src/link.js")
    symlink.external_attr = (0o120777 << 16)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(symlink, "../outside.js")
        archive.writestr("src/compression-bomb.js", "A" * 4096)

    members, coverage = read_mpk_text_members(path, "widgets/Unsafe.mpk")

    assert members == []
    assert coverage["files_skipped"] == 2
    assert set(coverage["skipped_members"]) == {
        "src/link.js",
        "src/compression-bomb.js",
    }


def test_mpk_encrypted_member_is_rejected_before_reading():
    from backend.repository.archives import _mpk_skip_reason

    encrypted = zipfile.ZipInfo("package.json")
    encrypted.flag_bits |= 0x1

    assert _mpk_skip_reason(encrypted, 0) == "encrypted"
