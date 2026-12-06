"""Deploy safety: the production flag refuses the dev SSRF switch, and the weekly
nuclei-templates refresh runs only when due.

Uses: core.config, worker.maintenance. Used by: pytest.
"""

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from core.config import Settings
from worker import maintenance


def test_production_refuses_dev_switch() -> None:
    with pytest.raises(ValidationError, match="SECFLASH_DEV_ALLOW_LOCAL"):
        Settings(secflash_production=True, secflash_dev_allow_local=True)
    assert Settings(secflash_production=True, secflash_dev_allow_local=False)
    assert Settings(secflash_production=False, secflash_dev_allow_local=True)


def test_template_refresh_runs_weekly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(maintenance.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(maintenance.subprocess, "run", fake_run)
    now = 1_000_000_000.0
    assert maintenance.refresh_nuclei_templates(str(tmp_path), now=now)
    assert calls[0][-2:] == ["-ud", str(tmp_path)]
    os.utime(tmp_path / maintenance.MARKER, (now, now))
    assert not maintenance.refresh_nuclei_templates(str(tmp_path), now=now + 3600)
    assert maintenance.refresh_nuclei_templates(str(tmp_path), now=now + 8 * 24 * 3600)
    assert len(calls) == 2


def test_template_refresh_failure_retries_next_day(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(maintenance.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(
        maintenance.subprocess,
        "run",
        lambda cmd, **_: subprocess.CompletedProcess(cmd, 1, "", "network down"),
    )
    now = 1_000_000_000.0
    assert not maintenance.refresh_nuclei_templates(str(tmp_path), now=now)
    age = now - (tmp_path / maintenance.MARKER).stat().st_mtime
    assert maintenance.REFRESH_EVERY - 24 * 3600 - 1 <= age <= maintenance.REFRESH_EVERY


def test_template_refresh_skips_without_nuclei(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(maintenance.shutil, "which", lambda _: None)
    assert not maintenance.refresh_nuclei_templates(str(tmp_path))
