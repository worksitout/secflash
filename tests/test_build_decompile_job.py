"""Tests for the decompile step inside the whole build check job (worker.jobs.build.run), with a
stand-in for jadx (the capped runner is replaced by a fake that writes a small source tree):
an uploaded Android build's code reaches the Android source rules, the issue is stored by class
and method and no path of made source reaches a stored row, the scan record says how much was
read, a later scan without Java or jadx says the step was skipped and leaves the issue open, and
a build whose code no longer does it closes the issue. Needs the database.

Uses: tests.build_fixtures, tests.helpers, worker.jobs.build.decompile,
worker.jobs.code_patterns.opengrep_run. Used by: pytest.
"""

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding, Scan
from tests.build_fixtures import release_apk
from tests.helpers import client, setup_admin
from worker.jobs.build import decompile
from worker.jobs.code_patterns import opengrep_run
from worker.jobs.uploads import session
from worker.main import run_one

LEAKY = """package com.example.shop;

import android.util.Log;

public class Login {
    public void signIn(String password) {
        Log.d("Login", "signing in " + password);
    }
}
"""
CAREFUL = LEAKY.replace(" + password", "")
PLACE = "apk/com.example.shop.Login#log_secrets"


def _jadx(monkeypatch: pytest.MonkeyPatch, source: str | None) -> None:
    """source: what the stand-in writes for com.example.shop.Login; None: jadx is not there."""
    if source is None:
        monkeypatch.setattr(decompile, "tool", lambda: None)
        return
    monkeypatch.setattr(decompile, "tool", lambda: ("/usr/bin/java", "/opt/jadx/jadx.jar"))

    def fake(cmd: list[str], cwd: Path, env: Any, output: Path, limit: float, **_caps: Any) -> Any:
        out = Path(cmd[cmd.index("--output-dir") + 1]) / "sources" / "com" / "example" / "shop"
        out.mkdir(parents=True)
        (out / "Login.java").write_text(source, encoding="utf-8")
        lib = out.parents[2] / "okhttp3"
        lib.mkdir()
        (lib / "Call.java").write_text(LEAKY.replace("com.example.shop", "okhttp3"), "utf-8")
        output.write_text("", encoding="utf-8")
        return 0, 300

    monkeypatch.setattr(opengrep_run, "_run_capped", fake)


def _scan(c: TestClient, db: Session, version: int, app_id: int | None = None) -> dict[str, Any]:
    body = release_apk({"classes.dex": b"dex\n035\0" + b"\0" * 64, "assets/v.txt": str(version)})
    params: dict[str, Any] = {"kind": "build", "filename": f"shop-{version}.apk"}
    if app_id is not None:
        params["app_id"] = app_id
    r = c.post("/api/uploads", params=params, content=body)
    assert r.status_code == 201, r.text
    while run_one(db):
        pass
    db.expire_all()
    up: dict[str, Any] = r.json()
    assert db.get(Scan, up["scan_id"]).status == "done"  # type: ignore[union-attr]
    return up


def _open(db: Session, app_id: int) -> dict[str, Finding]:
    return {f.location: f for f in db.query(Finding).filter_by(app_id=app_id, status="open")}


def _data(db: Session, scan_id: int) -> dict[str, Any]:
    row = db.query(CheckResult).filter_by(source="build_check", scan_id=scan_id).one()
    data: dict[str, Any] = row.data
    return data


def test_decompiled_code_is_read_named_and_followed_over_scans(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    _jadx(monkeypatch, LEAKY)
    first = _scan(c, db, 1)
    app_id = first["app_id"]
    found = _open(db, app_id)
    assert PLACE in found
    issue = found[PLACE]
    assert issue.check_id == "code.mobile.log_secrets"
    assert "com.example.shop.Login" in issue.title
    assert issue.evidence["class"] == "com.example.shop.Login"
    assert issue.evidence["methods"] == ["signIn"] and issue.evidence["decompiled"] is True
    assert not any("okhttp3" in place for place in found)
    data = _data(db, first["scan_id"])
    assert data["source"]["classes_read"] == 1 and data["source"]["library_classes_skipped"] == 1
    assert data["source"]["classes_not_read"] == 0 and data["source"]["ran"] is True
    assert data["scanners"][decompile.NAME].startswith("ran: 1 classes of the app read")
    assert "turned back into source" in data["note"]
    # Nothing of the made source is left: no folder, and no path or code line in any row.
    assert not list(session.scratch().iterdir())
    tables = db.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))
    for table in tables.scalars():
        rows = db.execute(text(f'SELECT CAST(t AS text) FROM "{table}" t')).scalars().all()  # noqa: S608
        blob = "\n".join(rows)
        assert "decompiled/" not in blob and "signing in" not in blob, table

    # Later, on a machine without Java or jadx: the step is skipped, the issue stays.
    _jadx(monkeypatch, None)
    second = _scan(c, db, 2, app_id)
    assert PLACE in _open(db, app_id)
    data = _data(db, second["scan_id"])
    assert data["scanners"][decompile.NAME] == decompile.SKIPPED and data["source"]["ran"] is False
    assert "never installed, run or decompiled" in data["note"]

    # The code no longer does it, and the class was read whole: fixed.
    _jadx(monkeypatch, CAREFUL)
    _scan(c, db, 3, app_id)
    assert PLACE not in _open(db, app_id)
