import tomllib
from pathlib import Path

import pytest

from backend.repository import __version__
from backend.repository.__main__ import main


def test_cli_exposes_version_and_help(capsys):
    with pytest.raises(SystemExit) as version:
        main(["--version"])
    assert version.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_result:
        main(["--help"])
    assert help_result.value.code == 0
    output = capsys.readouterr().out
    assert "scan" in output
    assert "gate" in output


def test_package_metadata_installs_console_entrypoint():
    metadata = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert metadata["project"]["name"] == "secguard-cli"
    assert metadata["project"]["version"] == __version__
    assert metadata["project"]["requires-python"] == ">=3.10"
    assert metadata["project"]["scripts"]["secguard"] == "backend.repository.__main__:main"
    assert metadata["project"]["dynamic"] == ["dependencies"]
    requirements = Path("requirements.in").read_text(encoding="utf-8").splitlines()
    assert requirements and all("==" in dependency for dependency in requirements if dependency.strip())


def test_cli_documents_supported_platforms_and_secure_upload():
    document = Path("docs/cli.md").read_text(encoding="utf-8")
    assert "Linux, macOS and Windows" in document
    assert "SECGUARD_API_TOKEN" in document
    assert "OIDC" in document
    assert "Ctrl+C" in document
    assert "SHA256SUMS" in document



def test_scan_progress_callback_reports_stages(tmp_path):
    from backend.repository.scanner import scan_repository

    (tmp_path / "app.py").write_text("def safe():\n    return True\n", encoding="utf-8")
    events = []
    scan_repository(tmp_path, {"name": "acme/progress"}, progress_callback=events.append)
    assert events == [
        "Preparing repository and dependency inventory.",
        "Analysing dependencies, source security and Mendix models.",
        "Assembling the scan report.",
        "Scan complete.",
    ]



def test_cli_progress_can_be_disabled(monkeypatch, tmp_path):
    from backend.repository import __main__ as cli

    captured = {}

    monkeypatch.setattr(cli, "_configure_scan_options", lambda arguments, token: ({}, None))
    monkeypatch.setattr(
        cli,
        "_execute_scan",
        lambda root, arguments, options, recorder: captured.update(options) or 0,
    )

    assert cli.main(["scan", str(tmp_path), "--no-progress"]) == 0
    assert "progress_callback" not in captured

    assert cli.main(["scan", str(tmp_path)]) == 0
    assert callable(captured["progress_callback"])


def test_cli_cancellation_returns_shell_interrupt_code(monkeypatch, tmp_path):
    from backend.repository import __main__ as cli

    monkeypatch.setattr(cli, "_configure_scan_options", lambda arguments, token: ({}, None))
    monkeypatch.setattr(cli, "_repository_scan_options", lambda arguments: {})
    monkeypatch.setattr(cli, "_repository_metadata", lambda arguments, root: {})
    monkeypatch.setattr(cli, "scan_repository", lambda *args, **kwargs: (_ for _ in ()).throw(KeyboardInterrupt()))

    assert cli.main(["scan", str(tmp_path), "--no-progress"]) == 130
