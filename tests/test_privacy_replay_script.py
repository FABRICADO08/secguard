"""The privacy replay utility is executable from any working directory."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def test_replay_script_bootstraps_repository_root_from_external_working_directory(tmp_path):
    register = tmp_path / "privacy-register.json"
    register.write_text(
        json.dumps({"success": True, "schema_version": 1, "events": []}),
        encoding="utf-8",
    )
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    script = Path(__file__).resolve().parents[1] / "scripts" / "replay_privacy_deletions.py"

    result = subprocess.run(
        [sys.executable, str(script), str(register)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"replayed": 0, "failed": 0, "results": []}
