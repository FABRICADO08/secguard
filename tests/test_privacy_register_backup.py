from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_privacy_register_backup_is_scheduled_and_authenticated():
    workflow = (ROOT / ".github" / "workflows" / "privacy-register-backup.yml").read_text(encoding="utf-8")
    assert 'cron: "37 1 * * *"' in workflow
    assert "SECGUARD_PRIVACY_EXPORT_API_TOKEN" in workflow
    assert "SECGUARD_PRODUCTION_URL" in workflow
    assert "/api/privacy/deletions/export" in workflow
    assert 'Authorization: Bearer $SECGUARD_PRIVACY_EXPORT_API_TOKEN' in workflow
    assert "https://*)" in workflow


def test_privacy_register_backup_encrypts_verifies_and_uploads_only_ciphertext():
    workflow = (ROOT / ".github" / "workflows" / "privacy-register-backup.yml").read_text(encoding="utf-8")
    assert "--symmetric --cipher-algo AES256" in workflow
    assert "cmp \"$REGISTER\" \"$BACKUP_DIR/verified.json\"" in workflow
    assert '"postgres/privacy/$ENCRYPTED_FILE"' in workflow
    assert '"postgres/privacy/secguard-privacy-$STAMP.manifest.json"' in workflow
    assert "rm -rf \"$RUNNER_TEMP/secguard-privacy-backup\"" in workflow
    assert "upload-artifact" not in workflow
