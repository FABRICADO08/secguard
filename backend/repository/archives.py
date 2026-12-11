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
    ".env", ".sh", ".bat", ".ps1",
})
SKIPPED_PARTS = frozenset({
    "node_modules", "dist", "build", "coverage", "__pycache__", ".git",
    "test", "tests", "__tests__", "spec", "specs",
})


@dataclass(frozen=True)
class ArchiveTextMember:
    path: str
    content: str


def read_mpk_text_members(path: Path, relative: str) -> tuple[list[ArchiveTextMember], dict]:
    """Read bounded UTF-8 text entries from an MPK ZIP without extracting files."""
    coverage = {
        "archives_scanned": 1,
        "members_scanned": 0,
        "files_skipped": 0,
        "errors": [],
        "skipped_members": [],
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
                if info.is_dir():
                    continue
                raw_name = info.filename.replace("\\\\", "/")
                member_path = PurePosixPath(raw_name)
                mode = info.external_attr >> 16
                if (
                    member_path.is_absolute()
                    or any(part in {"", ".", ".."} for part in member_path.parts)
                    or any(part.lower() in SKIPPED_PARTS for part in member_path.parts)
                    or stat.S_ISLNK(mode)
                ):
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(raw_name[:180])
                    continue
                if member_path.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                if info.flag_bits & 0x1:
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(raw_name[:180])
                    continue
                total_uncompressed += info.file_size
                ratio = info.file_size / max(info.compress_size, 1)
                if (
                    info.file_size > MAX_MPK_MEMBER_BYTES
                    or total_uncompressed > MAX_MPK_UNCOMPRESSED_BYTES
                    or ratio > MAX_COMPRESSION_RATIO
                ):
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(raw_name[:180])
                    continue
                try:
                    text = archive.read(info).decode("utf-8")
                except (UnicodeDecodeError, RuntimeError, zipfile.BadZipFile):
                    coverage["files_skipped"] += 1
                    coverage["skipped_members"].append(raw_name[:180])
                    continue
                members.append(ArchiveTextMember(f"{relative}!/{raw_name}", text))
                coverage["members_scanned"] += 1
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
        coverage["files_skipped"] = 1
        coverage["errors"].append("MPK archive is unreadable or is not a valid ZIP archive.")
    coverage["skipped_members_omitted"] = max(0, coverage["files_skipped"] - len(coverage["skipped_members"]))
    coverage["skipped_members"] = coverage["skipped_members"][:100]
    return members, coverage
