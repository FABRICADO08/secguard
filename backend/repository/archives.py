"""Bounded, non-extracting inspection of Mendix custom-widget MPK archives."""

from __future__ import annotations

import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


MAX_MPK_BYTES = 25 * 1024 * 1024
MAX_MPK_MEMBERS = 5_000
MAX_MPK_MEMBER_BYTES = 1024 * 1024
MAX_MPK_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
MAX_COMPRESSION_RATIO = 1_000

TEXT_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".java", ".kt", ".scala",
    ".go", ".rb", ".php", ".cs", ".json", ".xml", ".html", ".htm", ".css",
    ".scss", ".sass", ".yaml", ".yml", ".toml", ".properties", ".txt", ".md",
    ".env", ".sh", ".bat", ".ps1", ".exs", ".sbt", ".lock", ".jsonc", ".lockb",
})
TEXT_FILENAMES = frozenset({"pipfile"})
SKIPPED_PARTS = frozenset({
    "node_modules", "dist", "build", "coverage", "__pycache__", ".git",
    "test", "tests", "__tests__", "spec", "specs",
})


@dataclass(frozen=True)
class ArchiveTextMember:
    path: str
    content: str


def _mpk_member_path_is_unsafe(info: zipfile.ZipInfo, member_path: PurePosixPath) -> bool:
    mode = info.external_attr >> 16
    return (
        member_path.is_absolute()
        or any(part in {"", ".", ".."} for part in member_path.parts)
        or any(part.lower() in SKIPPED_PARTS for part in member_path.parts)
        or stat.S_ISLNK(mode)
    )


def _mpk_member_exceeds_limits(info: zipfile.ZipInfo, total_uncompressed: int) -> bool:
    ratio = info.file_size / max(info.compress_size, 1)
    return (
        info.file_size > MAX_MPK_MEMBER_BYTES
        or total_uncompressed + info.file_size > MAX_MPK_UNCOMPRESSED_BYTES
        or ratio > MAX_COMPRESSION_RATIO
    )


def _mpk_skip_reason(info: zipfile.ZipInfo, total_uncompressed: int) -> str | None:
    if info.is_dir():
        return "directory"
    member_path = PurePosixPath(info.filename.replace("\\", "/"))
    if _mpk_member_path_is_unsafe(info, member_path):
        return "unsafe-path-or-link"
    if member_path.suffix.lower() not in TEXT_SUFFIXES and member_path.name.casefold() not in TEXT_FILENAMES:
        return "unsupported-file-type"
    if info.flag_bits & 0x1:
        return "encrypted"
    if _mpk_member_exceeds_limits(info, total_uncompressed):
        return "size-or-compression-limit"
    return None


def _read_mpk_text_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, relative: str
) -> ArchiveTextMember | None:
    try:
        content = archive.read(info).decode("utf-8")
    except (UnicodeDecodeError, RuntimeError, zipfile.BadZipFile):
        return None
    name = info.filename.replace("\\", "/")
    return ArchiveTextMember(f"{relative}!/{name}", content)


def read_mpk_text_members(path: Path, relative: str) -> tuple[list[ArchiveTextMember], dict]:
    """Read bounded UTF-8 text entries from an MPK ZIP without extracting files."""
    coverage = {
        "archives_scanned": 1, "members_scanned": 0, "files_skipped": 0,
        "errors": [], "skipped_members": [],
    }
    members: list[ArchiveTextMember] = []
    if path.stat().st_size > MAX_MPK_BYTES:
        coverage["files_skipped"] = 1
        coverage["errors"].append("MPK archive exceeds the compressed-size limit.")
        return members, coverage
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_MPK_MEMBERS:
                coverage["files_skipped"] = 1
                coverage["errors"].append("MPK archive exceeds the member-count limit.")
                return members, coverage
            total_uncompressed = 0
            for info in infos:
                reason = _mpk_skip_reason(info, total_uncompressed)
                if reason == "directory" or reason == "unsupported-file-type":
                    continue
                if reason:
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(info.filename.replace("\\", "/")[:180])
                    continue
                total_uncompressed += info.file_size
                member = _read_mpk_text_member(archive, info, relative)
                if member is None:
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(info.filename.replace("\\", "/")[:180])
                    continue
                members.append(member)
                coverage["members_scanned"] += 1
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
        coverage["files_skipped"] = 1
        coverage["errors"].append("MPK archive is unreadable or is not a valid ZIP archive.")
    coverage["skipped_members_omitted"] = max(
        0, coverage["files_skipped"] - len(coverage["skipped_members"])
    )
    coverage["skipped_members"] = coverage["skipped_members"][:100]
    return members, coverage

