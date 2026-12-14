"""Quarterly-style Postgres and file-store restore drill against a real database."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from backend.storage import application_names, audit, db, findings, objectives, privacy, retention, scans, teams, triage
from backend.privacy.deletion import execute as delete_application_privacy
from backend.portfolio.triage import system_key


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

    admin = pg8000.connect(**db._connection_kwargs(_database_url(source_url, "postgres")))
    admin.autocommit = True
    try:
        with admin.cursor() as cursor:
            cursor.execute(f'CREATE DATABASE "{target_name}"')
    finally:
        admin.close()
    return _database_url(source_url, target_name)


def _drop_restore_database(source_url: str, target_name: str) -> None:
    import pg8000

    admin = pg8000.connect(**db._connection_kwargs(_database_url(source_url, "postgres")))
    admin.autocommit = True
    try:
        with admin.cursor() as cursor:
            cursor.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
                (target_name,),
            )
            cursor.execute(f'DROP DATABASE IF EXISTS "{target_name}"')
    finally:
        admin.close()


def _configure_database(monkeypatch, url: str) -> None:
    import pg8000

    db.reset()
    db._ready.clear()
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connector", lambda: pg8000.connect(**db._connection_kwargs(url)))


def _seed_source_database() -> str:
    scans.save_application(_application("old-scan", "2025-01-01T00:00:00+00:00"))
    scans.save_application(_application("latest-scan", "2026-12-02T00:00:00+00:00"))
    findings.save_findings("latest-scan", [{"id": "finding-restore-1", "severity": "high"}])
    deleted_id = f"privacy-after-backup-{uuid.uuid4().hex[:8]}"
    deleted_application = _application(deleted_id, "2026-12-02T00:00:00+00:00")
    deleted_application["repository"] = {"repository": {"name": f"example/{deleted_id}"}}
    scans.save_application(deleted_application)
    findings.save_findings(deleted_id, [{"id": "finding-delete-after-backup", "severity": "medium"}])
    application_names.set_name(f"example/{deleted_id}", "Delete after backup")
    triage.update_record(system_key(deleted_application), "finding-delete-after-backup",
                         lambda previous: ({"status": "accepted_risk"}, ""))
    teams.save([{"id": "platform", "name": "Platform", "applications": ["latest-scan", f"example/{deleted_id}"]}])
    objectives.save({"min_health": 90})
    audit.record({
        "at": 1796256000.0,
        "actor": "github:restore-drill",
        "method": "POST",
        "path": "/api/restore-drill",
        "status": 200,
        "address": "",
    })
    return deleted_id


def _prepare_data_directory(root: Path) -> Path:
    data_dir = root / "data"
    (data_dir / "reports").mkdir(parents=True)
    (data_dir / "evidence").mkdir(parents=True)
    (data_dir / "reports" / "portfolio.pdf").write_bytes(b"%PDF-1.7 representative report")
    (data_dir / "evidence" / "upload.json").write_text('{"artifact":"representative"}', encoding="utf-8")
    return data_dir


def _run_restore_script(source_url: str, target_url: str, data_dir: Path, output_dir: Path) -> None:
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


def _assert_restore_evidence(output_dir: Path) -> None:
    evidence = json.loads((output_dir / "result.json").read_text(encoding="utf-8"))
    assert evidence["status"] == "passed"
    assert evidence["schema_version"] == db.SCHEMA_VERSION
    assert evidence["applications"] == 3
    assert evidence["findings"] == 2
    assert evidence["audit_entries"] == 1
    assert evidence["restored_data_files"] == 2
    assert evidence["elapsed_seconds"] >= 0
    for name in ("backup.sha256", "data.sha256", "restore-list.txt"):
        assert (output_dir / name).is_file()


def _assert_restored_application(monkeypatch, target_url: str, output_dir: Path) -> None:
    _configure_database(monkeypatch, target_url)
    assert scans.load_application("latest-scan")["name"] == "latest-scan"
    assert findings.load_findings("latest-scan")[0]["id"] == "finding-restore-1"
    assert teams.load()[0]["name"] == "Platform"
    assert objectives.load()["min_health"] == 90
    assert audit.recent(5)[0]["actor"] == "github:restore-drill"
    assert (output_dir / "restored-data" / "reports" / "portfolio.pdf").read_bytes() == b"%PDF-1.7 representative report"
    uploaded = output_dir / "restored-data" / "evidence" / "upload.json"
    assert json.loads(uploaded.read_text(encoding="utf-8")) == {"artifact": "representative"}


def _assert_audit_and_retention_survive_restore() -> None:
    with pytest.raises(Exception):
        with db._connection(init=audit._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE audit_log SET actor = 'tampered'")
    with pytest.raises(Exception):
        with db._connection(init=audit._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("TRUNCATE TABLE audit_log")
    result = retention.prune(days=30, now=datetime(2026, 12, 3, tzinfo=UTC))
    assert result["deleted"] == ["old-scan"]
    assert not scans.application_exists("old-scan")
    assert scans.application_exists("latest-scan")


def _assert_deletion_tombstone_replay(monkeypatch, source_url: str, target_url: str, application_id: str, tmp_path: Path) -> None:
    from scripts.replay_privacy_deletions import replay

    _configure_database(monkeypatch, source_url)
    application = scans.load_application(application_id)
    request_id = f"privacy-post-backup-{uuid.uuid4().hex[:12]}"
    deleted = delete_application_privacy(application_id, request_id, "restore-drill")
    assert deleted["status"] == "completed"
    external_register = tmp_path / "external-privacy-register.json"
    external_register.write_text(json.dumps({"events": privacy.events(request_id)}), encoding="utf-8")

    _configure_database(monkeypatch, target_url)
    result = replay(external_register)
    assert result["replayed"] == 1 and result["failed"] == 0
    assert not scans.application_exists(application_id)
    assert findings.load_findings(application_id) == []
    assert triage.load_system(system_key(application)) == {}
    assert application_names.name_for(f"example/{application_id}") == ""
    assert f"example/{application_id}" not in teams.load()[0]["applications"]

def test_restore_drill_restores_schema_data_audit_and_file_artifacts(monkeypatch, tmp_path):
    source_url = os.environ.get("SECGUARD_TEST_POSTGRES_URL")
    if not source_url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")
    required = ("pg_dump", "pg_restore", "psql", "tar", "sha256sum")
    missing = [tool for tool in required if not shutil.which(tool)]
    if missing:
        pytest.skip(f"Restore tools missing: {', '.join(missing)}")

    target_name = f"secguard_restore_{uuid.uuid4().hex[:12]}"
    target_url = _create_restore_database(source_url, target_name)
    output_dir = Path(os.environ.get("SECGUARD_DRILL_OUTPUT_DIR", tmp_path / "restore-drill"))
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        _configure_database(monkeypatch, source_url)
        deleted_application_id = _seed_source_database()
        data_dir = _prepare_data_directory(tmp_path)
        _run_restore_script(source_url, target_url, data_dir, output_dir)
        _assert_restore_evidence(output_dir)
        _assert_restored_application(monkeypatch, target_url, output_dir)
        _assert_audit_and_retention_survive_restore()
        _assert_deletion_tombstone_replay(monkeypatch, source_url, target_url, deleted_application_id, tmp_path)
    finally:
        db.reset()
        _drop_restore_database(source_url, target_name)


def _seed_postgres_privacy_case():
    application_id = f"privacy-{uuid.uuid4().hex[:12]}"
    application = {
        "id": application_id,
        "name": "Privacy drill",
        "platform": "Repository",
        "repository": {"repository": {"name": f"privacy/{application_id}"}},
        "created_at": "2026-12-01T00:00:00+00:00",
        "updated_at": "2026-12-01T00:00:00+00:00",
    }
    scans.save_application(application)
    findings.save_findings(application_id, [{"id": "privacy-finding", "severity": "high"}])
    teams.save([{"id": "privacy-team", "name": "Privacy", "applications": [f"privacy/{application_id}"]}])
    application_names.set_name(f"privacy/{application_id}", "Privacy drill")
    triage.update_record(system_key(application), "privacy-finding", lambda previous: ({"status": "accepted_risk"}, ""))
    hold_id = f"hold-{uuid.uuid4().hex[:12]}"
    request_id = f"privacy-{uuid.uuid4().hex[:16]}"
    privacy.create_hold(hold_id, application_id, "Postgres integration test", "restore-drill")
    return application, hold_id, request_id


def _assert_hold_blocks_deletion(application_id: str, hold_id: str, request_id: str) -> None:
    blocked = delete_application_privacy(application_id, request_id, "restore-drill")
    assert blocked["status"] == "held"
    assert scans.application_exists(application_id)
    assert privacy.release_hold(hold_id, "restore-drill")


def _assert_application_data_removed(application: dict) -> None:
    application_id = application["id"]
    assert not scans.application_exists(application_id)
    assert findings.load_findings(application_id) == []
    assert triage.load_system(system_key(application)) == {}
    assert not teams.load()[0]["applications"]
    assert application_names.name_for(f"privacy/{application_id}") == ""


def _assert_deletion_tombstone_is_immutable(request_id: str) -> None:
    assert privacy.latest_event(request_id)["event"] == "completed"
    with pytest.raises(Exception):
        with db._connection(init=privacy._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE privacy_deletion_events SET actor = 'tampered' WHERE request_id = %s", (request_id,))
    with pytest.raises(Exception):
        with db._connection(init=privacy._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("TRUNCATE TABLE privacy_deletion_events")


def _assert_postgres_privacy_deletion(application, hold_id, request_id):
    application_id = application["id"]
    _assert_hold_blocks_deletion(application_id, hold_id, request_id)
    completed = delete_application_privacy(application_id, request_id, "restore-drill")
    assert completed["status"] == "completed"
    _assert_application_data_removed(application)
    _assert_deletion_tombstone_is_immutable(request_id)


def test_privacy_deletion_and_legal_holds_persist_in_real_postgres(monkeypatch):
    source_url = os.environ.get("SECGUARD_TEST_POSTGRES_URL")
    if not source_url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")
    _configure_database(monkeypatch, source_url)
    try:
        application, hold_id, request_id = _seed_postgres_privacy_case()
        _assert_postgres_privacy_deletion(application, hold_id, request_id)
    finally:
        db.reset()
