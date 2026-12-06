"""Tests for the repo scan end to end: the code scan job on a local git repo saves it without adding
a finding, and GET /api/cloud/repos shows it per app: Connected follows the account's token,
suggestions drop what was covered, an app with no repo or a changed repo says so, members can read
it, the demo-safe shape holds (no severity, no env value), and MCP's get_app section starts nothing.

Uses: worker.jobs (code_scan, code_github), app.routes.cloud, app.services.repo_scan, respx, git,
tests.helpers. Used by: pytest.
"""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, Job
from app.services.github import API
from app.services.settings import set_setting
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs import code_github
from worker.main import run_one

REPO = "me/shop"
SECRET = "not-a-real-secret-value"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture
def local_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A Next.js app on Vercel with Supabase and Stripe, and a fake secret in its env sample."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "origin"
    repo.mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    (repo / "package.json").write_text(
        json.dumps({"dependencies": {"@supabase/supabase-js": "2", "stripe": "16"}})
    )
    (repo / "vercel.json").write_text("{}")
    (repo / ".env.example").write_text(f"STRIPE_SECRET_KEY={SECRET}\n")
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(repo))
    return repo


def _github() -> None:
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "size": 10}
        )
    )
    respx.get(f"{API}/repos/{REPO}/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main"})
    )


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _app_with_repo(c: TestClient, url: str = "https://shop.example") -> dict[str, Any]:
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    with respx.mock:
        _github()
        app = c.post("/api/apps", json={"url": url}).json()
        assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    return app


def _result(db: Session, app_id: int, stack: dict[str, Any] | None, repo: str = REPO) -> None:
    db.add(
        CheckResult(
            app_id=app_id,
            source="code_scan",
            data={"repo": repo, "commit": "abc123", "repo_scan": stack},
        )
    )
    db.commit()


def _row(c: TestClient, app_id: int) -> dict[str, Any]:
    rows = c.get("/api/cloud/repos").json()
    return next(r for r in rows if r["app_id"] == app_id)


def _uses(row: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["id"]: s for s in row["uses"]}


STACK = {
    "services": [
        {"id": "supabase", "seen_in": ["package.json"]},
        {"id": "vercel", "seen_in": ["vercel.json"]},
        {"id": "stripe", "seen_in": ["package.json"]},
    ],
    "covered": ["rate_limiting"],
    "files_read": 2,
}


@respx.mock
def test_the_code_scan_saves_it_and_adds_no_finding(db: Session, local_repo: Path) -> None:
    c = _admin()
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    _github()
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    job = db.query(Job).filter_by(kind="code_scan").one()
    assert job.status == "done", job.error
    result = db.query(CheckResult).filter_by(app_id=app["id"], source="code_scan").one()
    stack = result.data["repo_scan"]
    assert {s["id"] for s in stack["services"]} == {"supabase", "stripe", "vercel"}
    assert result.data["scanners"]["repo scan"] == "ran: 3 services found"
    assert SECRET not in json.dumps(result.data)
    # A suggestion is never an issue, so nothing here can move a score or send an alert.
    titles = [f.title for f in db.query(Finding).filter_by(app_id=app["id"])]
    assert not [t for t in titles if "We didn't find" in t]
    row = _row(c, app["id"])
    assert row["state"] == "scanned" and row["commit"] == result.data["commit"]
    assert row["repo"] == REPO and row["scanned_at"]
    assert {s["name"] for s in row["uses"]} == {"Supabase", "Stripe", "Vercel"}


def test_connected_follows_the_accounts_token(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    _result(db, app["id"], STACK)
    uses = _uses(_row(c, app["id"]))
    assert uses["vercel"]["integration"] == "vercel" and uses["vercel"]["connected"] is False
    set_setting(db, "vercel_token", "v")
    db.commit()
    uses = _uses(_row(c, app["id"]))
    assert uses["vercel"]["connected"] is True
    assert uses["supabase"]["connected"] is False


def test_a_service_with_no_integration_has_no_connect(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    _result(db, app["id"], STACK)
    stripe = _uses(_row(c, app["id"]))["stripe"]
    assert stripe["integration"] is None and stripe["connected"] is False
    assert stripe["category"] == "Payments" and stripe["seen_in"] == ["package.json"]


def test_uses_keeps_the_catalogue_order_and_skips_ids_it_no_longer_lists(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    gone = {"id": "a-service-we-dropped", "seen_in": ["x"]}
    _result(db, app["id"], {**STACK, "services": [gone, *STACK["services"]]})
    assert [s["id"] for s in _row(c, app["id"])["uses"]] == ["vercel", "supabase", "stripe"]


def test_could_add_drops_what_was_covered_and_has_no_severity(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    _result(db, app["id"], STACK)
    row = _row(c, app["id"])
    ids = [g["id"] for g in row["could_add"]]
    assert "rate_limiting" not in ids and ids[0] == "error_tracking"
    first = row["could_add"][0]
    assert first["title"] == "We didn't find error tracking in this repo."
    assert first["options"][0]["free"] is True
    assert "severity" not in json.dumps(row)


def test_no_repo_and_not_scanned_yet(db: Session) -> None:
    c = _admin()
    bare = c.post("/api/apps", json={"url": "https://bare.example"}).json()
    app = _app_with_repo(c)
    assert _row(c, bare["id"])["state"] == "no_repo"
    assert _row(c, app["id"])["state"] == "not_scanned"
    _result(db, app["id"], None)  # an older code scan, or one where this step failed
    assert _row(c, app["id"])["state"] == "not_scanned"


def test_a_result_from_the_old_repo_doesnt_count(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    _result(db, app["id"], STACK, repo="me/old-site")
    row = _row(c, app["id"])
    assert row["state"] == "not_scanned" and row["uses"] == []


def test_a_preview_isnt_listed_and_a_project_filters(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    preview = App(
        url="https://pr-1.shop.example",
        host="pr-1.shop.example",
        name="pr-1",
        project_id=app["project_id"],
        parent_id=app["id"],
    )
    db.add(preview)
    db.commit()
    rows = c.get("/api/cloud/repos").json()
    assert [r["app_id"] for r in rows] == [app["id"]]
    assert c.get(f"/api/cloud/repos?project_id={app['project_id'] + 1}").json() == []


def test_members_can_read_it(db: Session) -> None:
    c = _admin()
    app = _app_with_repo(c)
    _result(db, app["id"], STACK)
    member, _ = invite_user(c, "m@example.com")
    r = member.get("/api/cloud/repos")
    assert r.status_code == 200 and r.json()[0]["app_id"] == app["id"]


def test_logged_out_gets_nothing(db: Session) -> None:
    assert client().get("/api/cloud/repos").status_code == 401


def test_mcp_get_app_section_starts_nothing(mcp_http: TestClient, db: Session) -> None:
    c, token, _ = _token("read")
    app = _app_with_repo(c)
    _result(db, app["id"], STACK)
    jobs = db.query(Job).count()
    ok, out = _call(mcp_http, token, "get_app", app_id=app["id"], sections=["repo_scan"])
    assert ok, out
    assert out["repo_scan"]["state"] == "scanned"
    assert {s["id"] for s in out["repo_scan"]["uses"]} == {"vercel", "supabase", "stripe"}
    assert out["repo_scan"]["could_add"][0]["title"].startswith("We didn't find ")
    assert db.query(Job).count() == jobs
    ok, plain = _call(mcp_http, token, "get_app", app_id=app["id"])
    assert ok and "repo_scan" not in plain
