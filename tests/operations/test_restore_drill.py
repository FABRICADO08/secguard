"""Quarterly-style Postgres and file-store restore drill against a real database."""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime
import shutil
import subprocess
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from backend.storage import audit, db, findings, objectives, scans, teams
from backend.storage import retention


def _application(application_id: str, updated_at: str) -> dict:
    return {
        "id": application_id,
        "name": application_id,
        "final_url": "",
        "requested_url": "",
        "platform": "Repository",
        "created_at": updated_at,
        "updated_at": updated_at,
        "repository": {"repository": {"name": "example/secguard"}},
    }


def _database_url(url: str, database: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


def _create_restore_database(source_url: str, target_name: str) -> str:
    import pg8000

    admin_url = _database_url(source_url, "postgres")
    connection = pg8000.connect(**db._connection_kwargs(admin_url))
    connection.autocommit = True
    try:
        with connection.cursor() as cursor:
            cursor.execute(f'CREATE DATABASE "{target_name}"')
        connection.commit()
    finally:
        connection.close()
    return _database_url(source_url, target_name)


def _drop_restore_database(source_url: str, target_name: str) -> None:
    import pg8000

    connection = pg8000.connect(**db._connection_kwargs(_database_url(source_url, "postgres")))
    try:
        connection.autocommit = True
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
                (target_name,),
            )
            cursor.execute(f'DROP DATABASE IF EXISTS "{target_name}"')
    finally:
        connection.close()


def test_restore_drill_restores_schema_data_audit_and_file_artifacts(monkeypatch, tmp_path):
    source_url = os.environ.get("SECGUARD_TEST_POSTGRES_URL")
    if not source_url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")
    for executable in ("pg_dump", "pg_restore", "psql", "tar", "sha256sum"):
        if not shutil.which(executable):
            pytest.skip(f"{executable} is not installed")

    target_name = f"secguard_restore_{uuid.uuid4().hex[:12]}"
    target_url = _create_restore_database(source_url, target_name)
    data_dir = tmp_path / "data"
    (data_dir / "reports").mkdir(parents=True)
    (data_dir / "evidence").mkdir(parents=True)
    (data_dir / "reports" / "portfolio.pdf").write_bytes(b"%PDF-1.7 representative report")
    (data_dir / "evidence" / "upload.json").write_text('{"artifact":"representative"}', encoding="utf-8")
    output_dir = Path(os.environ.get("SECGUARD_DRILL_OUTPUT_DIR", tmp_path / "restore-drill"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        db.reset()
        db._ready.clear()
        monkeypatch.setattr(db, "use_database", lambda: True)
        monkeypatch.setattr(db, "_connector", lambda: __import__("pg8000").connect(**db._connection_kwargs(source_url)))

        scans.save_application(_application("old-scan", "2025-01-01T00:00:00+00:00"))
        scans.save_application(_application("latest-scan", "2026-12-02T00:00:00+00:00"))
        findings.save_findings("latest-scan", [{"id": "finding-restore-1", "severity": "high"}])
        teams.save([{"id": "platform", "name": "Platform", "applications": ["latest-scan"]}])
        objectives.save({"security_score": 90})
        audit.record({
            "at": 1796256000.0,
            "actor": "github:restore-drill",
            "method": "POST",
            "path": "/api/restore-drill",
            "status": 200,
            "address": "127.0.0.1",
        })

        env = os.environ.copy()
        env.update({
            "SECGUARD_DRILL_SOURCE_POSTGRES_URL": source_url,
            "SECGUARD_DRILL_TARGET_POSTGRES_URL": target_url,
            "SECGUARD_DRILL_DATA_DIR": str(data_dir),
            "SECGUARD_DRILL_OUTPUT_DIR": str(output_dir),
        })
        result = subprocess.run(
            ["bash", "scripts/restore_drill.sh"],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        assert result.returncode == 0, result.stdout + result.stderr

        evidence = json.loads((output_dir / "result.json").read_text(encoding="utf-8"))
        assert evidence == {
            "status": "passed",
            "schema_version": db.SCHEMA_VERSION,
            "applications": 2,
            "findings": 1,
            "audit_entries": 1,
            "restored_data_files": 2,
            "elapsed_seconds": evidence["elapsed_seconds"],
        }
        assert (output_dir / "backup.sha256").is_file()
        assert (output_dir / "data.sha256").is_file()
        assert (output_dir / "restored-data" / "reports" / "portfolio.pdf").read_bytes() == b"%PDF-1.7 representative report"
        assert json.loads((output_dir / "restored-data" / "evidence" / "upload.json").read_text()) == {
            "artifact": "representative"
        }

        db._ready.clear()
        monkeypatch.setattr(db, "_connector", lambda: __import__("pg8000").connect(**db._connection_kwargs(target_url)))
        assert scans.load_application("latest-scan")["name"] == "latest-scan"
        assert findings.load_findings("latest-scan")[0]["id"] == "finding-restore-1"
        assert teams.load()[0]["name"] == "Platform"
        assert objectives.load()["security_score"] == 90
        assert audit.recent(5)[0]["actor"] == "github:restore-drill"

        # Append-only audit protection must survive pg_dump/pg_restore.
        with pytest.raises(Exception):
            with db._connection(init=audit._init_schema) as connection, connection.cursor() as cursor:
                cursor.execute("UPDATE audit_log SET actor = 'tampered'")

        # Restored data remains subject to normal retention: old scans are
        # removed, while each system's newest scan remains available.
        pruned = retention.prune(days=30, now=datetime(2026, 12, 3, tzinfo=UTC))
        assert pruned["deleted"] == ["old-scan"]
        assert not scans.application_exists("old-scan")
        assert scans.application_exists("latest-scan")
    finally:
        db.reset()
        _drop_restore_database(source_url, target_name)
