"""Tests for uploading a file to scan: the upload endpoint (who may, the size cap, content
checks, the stored file's name), the code scan of an uploaded repo zip in the worker, deletion
of the file and the unpacked tree after success, failure and cancel, the 24-hour sweep, that no
secret and no file content reaches a stored row or the log, that a newer upload replaces the
picture, and that nothing of it exists over MCP.

Uses: tests.helpers, tests.upload_helpers, tests.mcp_helpers, worker.main, app.services.uploads.
Used by: pytest.
"""

import json
import logging
import os
import shutil
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Event, Finding, Job, Scan, Upload
from app.services import limits, uploads
from app.services.scans import ScanRefused, create_scan
from core.config import get_settings
from core.secret_places import KEY_LOCATION
from core.uploads import MB
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _rpc, _token_more
from tests.upload_helpers import on_disk, zip_bytes
from worker.jobs import secret_tool
from worker.jobs.uploads import session
from worker.main import run_one, sweep_uploads

TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
MARKER = "BODY-TEXT-MARKER-7731"
UNPINNED = json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["-y", "docs-server"]}}})
REPO: dict[str, bytes | str] = {
    "shop-main/.mcp.json": UNPINNED,
    "shop-main/config.js": f'// {MARKER}\nconst t = "{TOKEN}";\n',
    "shop-main/README.md": f"# Shop\n{MARKER}\n",
}


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _send(c: TestClient, body: bytes, kind: str = "repo_zip", **params: Any) -> Any:
    query = {"kind": kind, "filename": "shop-main.zip", **params}
    return c.post(
        "/api/uploads", params=query, content=body, headers={"Content-Type": "application/zip"}
    )


def _stored() -> set[str]:
    return on_disk(Path(get_settings().upload_dir))


def _trees() -> list[Path]:
    return list(session.scratch().iterdir())


def _run(db: Session) -> None:
    while run_one(db):
        pass
    db.expire_all()


def test_upload_makes_an_app_and_queues_its_scan(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    r = _send(c, body, name="Shop")
    assert r.status_code == 201, r.text
    up = r.json()
    assert up["kind"] == "repo_zip" and up["state"] == "stored" and up["size_bytes"] == len(body)
    assert up["filename"] == "shop-main.zip" and len(up["sha256"]) == 64
    app = c.get(f"/api/apps/{up['app_id']}").json()
    assert app["name"] == "Shop" and app["url"] is None and app["repo"] is None
    assert app["upload_kind"] == "repo_zip"
    scan = c.get(f"/api/scans/{up['scan_id']}").json()
    assert scan["trigger"] == "upload" and [j["kind"] for j in scan["jobs"]] == ["code_scan"]
    job = db.query(Job).one()
    assert job.payload["upload_id"] == up["id"] and job.heavy and job.max_attempts == 1
    # One file in the folder, under a random name that says nothing about the upload.
    (name,) = _stored()
    row = db.get(Upload, up["id"])
    assert row is not None and row.stored_name == name and len(name) == 32
    assert "shop" not in name and "zip" not in name
    assert row.user_id == 1
    assert c.get(f"/api/apps/{app['id']}/uploads").json()[0]["id"] == up["id"]
    event = db.query(Event).filter_by(kind="upload_added").one()
    assert event.user_id == 1 and event.data["sha256"] == up["sha256"]
    # No route hands a file back: the answer names no path and no stored name.
    assert name not in r.text and "upload_dir" not in r.text


def test_who_may_upload(db: Session) -> None:
    admin = _admin()
    body = zip_bytes(REPO)
    assert _send(client(), body).status_code == 401  # not signed in
    no_header = TestClient(admin.app, cookies=admin.cookies)
    assert (
        no_header.post("/api/uploads?kind=repo_zip&filename=a.zip", content=body).status_code == 403
    )
    member, _ = invite_user(admin)
    r = _send(member, body, name="Member app")  # a member may, as they may start a scan
    assert r.status_code == 201, r.text
    assert db.get(Upload, r.json()["id"]).user_id == 2  # type: ignore[union-attr]
    assert not _stored() - {db.get(Upload, r.json()["id"]).stored_name}  # type: ignore[union-attr]


def test_size_cap_from_the_setting_and_the_plan(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    monkeypatch.setenv("UPLOAD_MAX_MB", "1")
    get_settings.cache_clear()
    assert c.get("/api/limits").json()["upload_mb"] == 1
    big = zip_bytes({"blob.bin": os.urandom(MB + 4096)})
    r = _send(c, big)
    assert r.status_code == 413 and "larger than 1 MB" in r.json()["detail"]
    # A sender that doesn't say how much is coming is stopped while it streams.
    r = c.post(
        "/api/uploads",
        params={"kind": "repo_zip", "filename": "a.zip"},
        content=(big[i : i + 65536] for i in range(0, len(big), 65536)),
    )
    assert r.status_code == 413
    assert not _stored() and db.query(Upload).count() == 0 and db.query(App).count() == 0
    # The plan's limit wins when it is lower than the setting.
    monkeypatch.setenv("UPLOAD_MAX_MB", "50")
    get_settings.cache_clear()
    limits.put(db, limits.Limits(upload_mb=1))
    db.commit()
    assert c.get("/api/limits").json()["upload_mb"] == 1
    assert _send(c, big).status_code == 413
    assert _send(c, zip_bytes(REPO)).status_code == 201


@pytest.mark.parametrize(
    ("body", "kind", "says"),
    [
        (b"\x89PNG\r\n\x1a\n" + b"\0" * 300, "repo_zip", "not a zip"),
        (b"plain text renamed to .zip", "repo_zip", "not a zip"),
        (b"PK\x03\x04" + b"\0" * 300, "repo_zip", "damaged"),
        (b"", "repo_zip", "No file"),
        (zip_bytes({"AndroidManifest.xml": "x", "classes.dex": "x"}), "repo_zip", "not a repo zip"),
        (zip_bytes(REPO), "build", "not a mobile build"),
        (zip_bytes({}), "repo_zip", "not a zip"),
    ],
)
def test_wrong_content_is_refused_and_nothing_is_kept(
    db: Session, body: bytes, kind: str, says: str
) -> None:
    c = _admin()
    r = _send(c, body, kind=kind)
    assert r.status_code == 400 and says in r.json()["detail"], r.text
    assert not _stored() and db.query(Upload).count() == 0 and db.query(App).count() == 0


def test_the_scan_reads_the_zip_and_deletes_it(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c = _admin()
    up = _send(c, zip_bytes(REPO), name="Shop").json()
    _run(db)
    scan = db.get(Scan, up["scan_id"])
    assert scan is not None and scan.status == "done", db.query(Job).one().last_error
    # Gone: the stored file and the unpacked tree. Kept: the row, saying so.
    assert not _stored() and not _trees()
    row = db.get(Upload, up["id"])
    assert row is not None and row.state == "scanned" and row.deleted_at is not None
    assert db.query(Event).filter_by(kind="upload_deleted").count() == 1
    result = db.query(CheckResult).filter_by(source="code_scan").one()
    info = result.data["upload"]
    assert result.data["repo"] is None and result.data["commit"] is None
    assert info["history"] is False and info["files"] == 3 and "git history" in info["note"]
    # The agent config file is read as text: one server with no fixed version.
    found = {f.check_id: f for f in db.query(Finding).filter_by(app_id=up["app_id"])}
    assert "code.agent.unpinned" in found
    assert found["code.agent.unpinned"].location.startswith("upload/.mcp.json")
    assert "link" not in json.dumps(found["code.agent.unpinned"].evidence)
    if shutil.which(secret_tool.name()):
        leak = found["code.secret.github-pat"]
        # Told apart by the key's id, not by its line.
        assert leak.severity == "critical" and KEY_LOCATION.search(leak.location)
        assert leak.location.startswith("upload#key:")
        assert leak.evidence == {
            "rule": "github-pat",
            "file": "config.js",
            "line": 2,
            "history": False,
            "places": [{"file": "config.js", "line": 2}],
            "places_count": 1,
        }
    else:
        assert result.data["scanners"][secret_tool.name()] == "not installed"
    _nothing_leaked(db, caplog)
    # The app has no repo to pull from: a scan by name, a retry and a re-check need a new file.
    r = c.post("/api/scans", json={"app_id": up["app_id"], "kinds": ["code_scan"]})
    assert r.status_code == 400 and "Upload the file again" in r.json()["detail"]
    assert c.post("/api/scans", json={"app_id": up["app_id"], "kind": "full"}).status_code == 400
    assert c.post(f"/api/scans/{up['scan_id']}/retry").status_code == 400


def _nothing_leaked(db: Session, caplog: pytest.LogCaptureFixture) -> None:
    """No key and no file content in any stored row or in the log."""
    tables = db.execute(
        text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    ).scalars()
    for table in tables:
        dump = db.execute(text(f'SELECT CAST(t AS text) FROM "{table}" t')).scalars().all()  # noqa: S608
        blob = "\n".join(dump)
        assert TOKEN not in blob and TOKEN[4:20] not in blob, table
        assert MARKER not in blob, table
    assert TOKEN not in caplog.text and MARKER not in caplog.text


def test_a_refused_archive_fails_the_scan_and_is_deleted(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c = _admin()
    evil = zip_bytes([("ok.txt", MARKER), ("../../evil.txt", f"{TOKEN}")])
    up = _send(c, evil).json()  # the index is fine; the worker reads the names
    _run(db)
    scan = db.get(Scan, up["scan_id"])
    job = db.query(Job).one()
    assert scan is not None and scan.status == "failed" and job.attempts == 1
    assert "outside its own folder" in job.last_error and "evil.txt" not in job.last_error
    assert not _stored() and not _trees()
    row = db.get(Upload, up["id"])
    assert row is not None and row.state == "failed" and row.deleted_at is not None
    assert db.query(Finding).count() == 0
    _nothing_leaked(db, caplog)


def test_a_scanner_crash_still_deletes_everything(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from worker.jobs import code_text

    def boom(*_a: object) -> None:
        raise RuntimeError("scanner blew up")

    monkeypatch.setattr(code_text, "read", boom)
    c = _admin()
    up = _send(c, zip_bytes(REPO)).json()
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "failed"  # type: ignore[union-attr]
    assert db.query(Job).one().status == "failed"  # one try: the file is gone
    assert not _stored() and not _trees()
    assert db.get(Upload, up["id"]).state == "failed"  # type: ignore[union-attr]


def test_a_changed_file_is_not_read(db: Session) -> None:
    c = _admin()
    up = _send(c, zip_bytes(REPO)).json()
    (name,) = _stored()
    path = Path(get_settings().upload_dir) / name
    path.write_bytes(zip_bytes({"other.txt": "swapped"}))
    _run(db)
    assert "not the file that was uploaded" in db.query(Job).one().last_error
    assert not _stored() and db.get(Upload, up["id"]).state == "failed"  # type: ignore[union-attr]


def test_cancel_deletes_the_file_at_once(db: Session) -> None:
    c = _admin()
    up = _send(c, zip_bytes(REPO)).json()
    assert len(_stored()) == 1
    assert c.post(f"/api/scans/{up['scan_id']}/cancel").status_code == 200
    assert not _stored()
    db.expire_all()
    row = db.get(Upload, up["id"])
    assert row is not None and row.state == "failed" and row.deleted_at is not None


def test_sweep_after_24_hours_and_orphans(db: Session) -> None:
    c = _admin()
    up = _send(c, zip_bytes(REPO)).json()
    folder = Path(get_settings().upload_dir)
    young, old = folder / "0123456789abcdef0123456789abcdef.part", folder / "left-behind.part"
    young.write_bytes(b"still arriving")
    old.write_bytes(b"a stream that broke off")
    os.utime(old, (time.time() - 2 * uploads.ORPHAN_SECONDS,) * 2)
    assert sweep_uploads(db) == 1  # only the old orphan; the queued upload is 0 hours old
    assert not old.exists() and young.exists() and len(_stored()) == 2
    row = db.get(Upload, up["id"])
    assert row is not None and row.state == "stored"
    # 23 hours: still waiting. 25 hours: gone, although its scan never ran.
    row.created_at = utcnow() - timedelta(hours=23)
    db.commit()
    assert uploads.sweep(db) == 0
    row.created_at = utcnow() - timedelta(hours=25)
    db.commit()
    assert uploads.sweep(db) == 1
    db.expire_all()
    assert _stored() == {young.name}
    assert row.state == "expired" and row.deleted_at is not None
    # The job that finally runs finds no file and says so, once.
    _run(db)
    job = db.query(Job).one()
    assert job.status == "failed" and "no longer there" in job.last_error


def test_sweep_cleans_up_after_a_deleted_scan_and_old_trees(db: Session) -> None:
    c = _admin()
    up = _send(c, zip_bytes(REPO)).json()
    db.execute(text("DELETE FROM scans"))  # the row loses its scan; the file has no reader
    db.commit()
    stale = session.work_dir()
    (stale / "tree").mkdir()
    fresh = session.work_dir()
    os.utime(stale, (time.time() - 2 * session.STALE_SECONDS,) * 2)
    assert sweep_uploads(db) == 2
    assert not _stored() and not stale.exists() and fresh.exists()
    assert db.get(Upload, up["id"]).state == "failed"  # type: ignore[union-attr]


def test_a_newer_upload_replaces_the_picture(db: Session) -> None:
    c = _admin()
    first = _send(c, zip_bytes(REPO), name="Shop").json()
    busy = _send(c, zip_bytes(REPO), app_id=first["app_id"])
    assert busy.status_code == 409 and "still waiting" in busy.json()["detail"]
    _run(db)
    issue = db.query(Finding).filter_by(check_id="code.agent.unpinned").one()
    assert issue.status == "open"
    pinned = json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["docs-server@1.2.3"]}}})
    second = _send(c, zip_bytes({"shop-main/.mcp.json": pinned}), app_id=first["app_id"])
    assert second.status_code == 201, second.text
    assert second.json()["app_id"] == first["app_id"] and db.query(App).count() == 1
    _run(db)
    db.refresh(issue)
    assert issue.status == "fixed"  # not found any more: closed, as after a new commit
    assert [u["state"] for u in c.get(f"/api/apps/{first['app_id']}/uploads").json()] == [
        "scanned",
        "scanned",
    ]
    assert not _stored() and not _trees()


def test_only_a_few_files_wait_at_once(db: Session) -> None:
    c = _admin()
    for i in range(uploads.MAX_WAITING):
        assert _send(c, zip_bytes(REPO), name=f"App {i}").status_code == 201
    r = _send(c, zip_bytes(REPO), name="One too many")
    assert r.status_code == 429 and "already waiting" in r.json()["detail"]
    assert len(_stored()) == uploads.MAX_WAITING and db.query(App).count() == uploads.MAX_WAITING
    # An app made from a file is never scheduled: a scan of it needs a newer file.
    assert {a.schedule_hours for a in db.query(App)} == {0}
    first = db.query(Scan).order_by(Scan.id).first()
    assert first is not None
    assert c.post(f"/api/scans/{first.id}/cancel").status_code == 200  # its file goes at once
    assert _send(c, zip_bytes(REPO), name="Now it fits").status_code == 201


def test_an_app_with_a_github_repo_takes_no_zip(db: Session) -> None:
    c = _admin()
    app = c.post("/api/apps", json={"repo": "owner/shop"}).json()
    r = _send(c, zip_bytes(REPO), app_id=app["id"])
    assert r.status_code == 400 and "GitHub repo" in r.json()["detail"]
    assert _send(c, zip_bytes(REPO), app_id=999).status_code == 404
    assert not _stored()


def test_a_website_app_can_take_a_zip_and_keeps_its_shape(db: Session) -> None:
    c = _admin()
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    up = _send(c, zip_bytes(REPO), app_id=app["id"]).json()
    after = c.get(f"/api/apps/{app['id']}").json()
    assert after["url"] == "https://shop.example" and after["upload_kind"] == "repo_zip"
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "done"  # type: ignore[union-attr]
    # A full report runs the web checks and leaves the code scan out: there is no file to read.
    full = c.post("/api/scans", json={"app_id": app["id"], "kind": "full"}).json()
    kinds = {j["kind"] for j in c.get(f"/api/scans/{full['id']}").json()["jobs"]}
    assert "headers" in kinds and "code_scan" not in kinds and "build_check" not in kinds


def test_no_upload_over_mcp(db: Session, mcp_http: TestClient) -> None:
    from app.mcptools.scans import SCAN_CHECKS

    c = _admin()
    assert "build_check" not in SCAN_CHECKS
    _, token, _ = _token_more(c, "full")
    tools = _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    assert tools and not [t["name"] for t in tools if "upload" in json.dumps(t).lower()]
    # The MCP endpoint is the only door for a token: the upload route wants a signed-in person.
    bearer = {"Authorization": f"Bearer {token}", "X-SecFlash": "1"}
    r = TestClient(c.app).post(
        "/api/uploads?kind=repo_zip&filename=a.zip", content=zip_bytes(REPO), headers=bearer
    )
    assert r.status_code == 401 and not _stored()
    up = _send(c, zip_bytes(REPO), name="Shop").json()
    _run(db)
    ok, said = _call(mcp_http, token, "run_scan", app_id=up["app_id"], checks=["build_check"])
    assert not ok and "Unknown checks" in said
    app = db.get(App, up["app_id"])
    assert app is not None
    for kinds in (["code_scan"], ["build_check"]):
        with pytest.raises(ScanRefused):
            create_scan(db, app, trigger="mcp", kinds=kinds)
    # A job that claims an upload it doesn't own reads nothing.
    with pytest.raises(ScanRefused):
        create_scan(db, app, trigger="mcp", kinds=["code_scan"], payload={"upload_id": up["id"]})


def test_a_zips_secrets_get_the_same_triage_as_a_clones(tmp_path: Path) -> None:
    """No history to read, but the same judgement of each match: a key that is public by
    design is left out and counted, the generic rule stays at medium, a provider key is
    critical. The key is read from the file in memory and never kept."""
    from worker.jobs import code_upload

    google = "AIza" + "SyA9fQ2xR7mL4pK8vT1zB6nH3cJ5dW0gYeU"
    generic = "q7Zp2Xv9Lm4Kc8Rt1Wb6Ns3Hd5Jf0GyA"
    (tmp_path / "config.js").write_text(
        f'const maps = "{google}";\nconst t = "{TOKEN}";\nconst api_key = "{generic}";\n',
        encoding="utf-8",
    )

    def leak(rule: str, line: int) -> dict[str, Any]:
        return {
            "RuleID": rule,
            "File": str(tmp_path / "config.js"),
            "StartLine": line,
            "EndLine": line,
            "Match": "REDACTED",
        }

    left_out: dict[str, int] = {}
    report = [leak("gcp-api-key", 1), leak("github-pat", 2), leak("generic-api-key", 3)]
    found = code_upload.secret_findings(report, "upload", tmp_path, left_out)
    assert left_out == {"public by design": 1}
    assert [(f.check_id, f.severity, f.evidence["line"]) for f in found] == [
        ("code.secret.github-pat", "critical", 2),
        ("code.secret.generic-api-key", "medium", 3),
    ]
    assert all(KEY_LOCATION.search(f.location) for f in found)
    assert "generic pattern" in found[1].summary and "generic pattern" not in found[0].summary
    stored = json.dumps([f.model_dump() for f in found])
    assert TOKEN not in stored and google not in stored and generic not in stored
