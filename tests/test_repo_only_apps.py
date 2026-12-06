"""Tests for repo-only apps (a GitHub repo, no website address): adding one in the dashboard and
over MCP (pending), the code scan as the only check (web checks refused, a full or scheduled scan
cut down to it), Gatus leaving it out, the worker's last stop, and the routes that need an
address answering plainly. Adding an address turns it into a normal app.
Uses: tests.helpers, tests.mcp_helpers, app.services (scans, deploy_hooks), worker (main, uptime,
queue). Used by: pytest.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Job, Scan
from app.services import deploy_hooks
from app.services.scans import ScanRefused, create_scan, retry_scan
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker import queue
from worker.jobs.uptime import build_config
from worker.main import run_one


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _repo_app(c: TestClient, repo: str = "owner/postboard", **extra: object) -> dict[str, Any]:
    r = c.post("/api/apps", json={"repo": repo, **extra})
    assert r.status_code == 201, r.text
    out: dict[str, Any] = r.json()
    return out


def test_add_a_repo_only_app(db: Session) -> None:
    c = _admin()
    app = _repo_app(c, "https://github.com/owner/postboard")
    assert app["url"] is None and app["host"] is None
    assert app["repo"] == "owner/postboard" and app["name"] == "postboard"
    assert app["status"] == "active" and app["pages"] == []
    assert any(a["id"] == app["id"] for a in c.get("/api/apps").json())
    assert c.get(f"/api/apps/{app['id']}").json()["url"] is None
    named = _repo_app(c, "owner/other", name="Other one")
    assert named["name"] == "Other one"


def test_repo_only_needs_a_good_repo_and_no_twin(db: Session) -> None:
    c = _admin()
    assert c.post("/api/apps", json={}).status_code == 422
    assert c.post("/api/apps", json={"url": "", "repo": ""}).status_code == 422
    bad = c.post("/api/apps", json={"repo": "not a repo"})
    assert bad.status_code == 422 and "owner/name" in bad.json()["detail"]
    _repo_app(c, "owner/postboard")
    assert c.post("/api/apps", json={"repo": "Owner/PostBoard"}).status_code == 409
    # A website app may name a repo too; it isn't a twin of the repo-only one.
    site = c.post("/api/apps", json={"url": "https://postboard.example", "repo": "owner/postboard"})
    assert site.status_code == 201 and site.json()["repo"] == "owner/postboard"


def test_only_an_admin_names_a_repo(db: Session) -> None:
    member, _ = invite_user(_admin())
    refused = member.post("/api/apps", json={"repo": "owner/postboard"})
    assert refused.status_code == 403
    assert member.post("/api/apps", json={"url": "https://member.example"}).status_code == 201


def test_two_repo_only_apps_share_the_null_url(db: Session) -> None:
    c = _admin()
    _repo_app(c, "owner/one")
    _repo_app(c, "owner/two")  # the unique url column allows many NULLs
    assert len(list(db.scalars(select(App).where(App.url.is_(None))))) == 2


def test_only_the_code_scan_runs_on_a_repo_only_app(db: Session) -> None:
    c = _admin()
    app_id = int(_repo_app(c)["id"])
    refused = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers", "code_scan"]})
    assert refused.status_code == 400
    assert "no website address" in refused.json()["detail"]
    assert "Security headers" in refused.json()["detail"]
    one = c.post("/api/scans", json={"app_id": app_id, "kind": "speed"})
    assert one.status_code == 400
    ok = c.post("/api/scans", json={"app_id": app_id, "kinds": ["code_scan"]})
    assert ok.status_code == 201, ok.text
    jobs = list(db.scalars(select(Job).where(Job.scan_id == ok.json()["id"])))
    assert [j.kind for j in jobs] == ["code_scan"]


def test_a_full_or_scheduled_scan_is_cut_to_the_code_scan(db: Session) -> None:
    c = _admin()
    app = db.get(App, int(_repo_app(c)["id"]))
    assert app is not None
    scan = create_scan(db, app, "full", trigger="schedule")
    assert [j.kind for j in db.scalars(select(Job).where(Job.scan_id == scan.id))] == ["code_scan"]
    scan.status = "failed"
    for job in db.scalars(select(Job).where(Job.scan_id == scan.id)):
        job.status = "failed"
    db.flush()
    again = retry_scan(db, scan)
    assert [j.kind for j in db.scalars(select(Job).where(Job.scan_id == again.id))] == ["code_scan"]
    app.repo = None  # only possible in the database: the API refuses to unlink it
    with pytest.raises(ScanRefused, match="no website address"):
        create_scan(db, app, "full")


def test_gatus_leaves_a_repo_only_app_out(db: Session) -> None:
    c = _admin()
    repo_id = int(_repo_app(c)["id"])
    site_id = c.post("/api/apps", json={"url": "https://watched.example"}).json()["id"]
    apps = list(db.scalars(select(App).order_by(App.id)))
    names = {e["name"] for e in build_config(apps, check_dns=False)["endpoints"]}
    assert f"app-{site_id}" in names
    assert not names & {f"app-{repo_id}", f"cert-{repo_id}", f"domain-{repo_id}"}


def test_the_worker_fails_a_web_check_that_reached_one(db: Session) -> None:
    c = _admin()
    app_id = int(_repo_app(c)["id"])
    scan = Scan(app_id=app_id, kind="custom", trigger="manual", status="queued", summary={})
    db.add(scan)
    db.flush()
    queue.enqueue(db, "headers", {"app_id": app_id}, scan_id=scan.id)
    db.commit()
    assert run_one(db) is True
    job = db.scalar(select(Job).where(Job.scan_id == scan.id))
    assert job is not None and job.status == "failed"
    assert "no website address" in (job.last_error or "")


def test_routes_that_need_an_address_answer_plainly(db: Session) -> None:
    c = _admin()
    app_id = int(_repo_app(c)["id"])
    assert c.post(f"/api/apps/{app_id}/discover").status_code == 400
    assert c.get(f"/api/apps/{app_id}/speed/pages").json()["pages"] == []
    assert c.get(f"/api/apps/{app_id}/speed").json()["pages"] == []
    assert c.get(f"/api/apps/{app_id}/uptime").status_code == 200
    preview = c.post(f"/api/apps/{app_id}/previews", json={"url": "https://pr-1.example"})
    assert preview.status_code == 400 and "no website address" in preview.json()["detail"]
    assert c.post(f"/api/apps/{app_id}/deploy-hook").status_code == 400
    app = db.get(App, app_id)
    assert app is not None and deploy_hooks.run(db, app) is False
    # Settings: the name and scope save; pages can't, and the repo can't be unlinked.
    ok = c.patch(f"/api/apps/{app_id}", json={"name": "", "key_pages": [], "repo_exclude": "x/"})
    assert ok.status_code == 200 and ok.json()["name"] == "postboard"
    pages = c.patch(f"/api/apps/{app_id}", json={"key_pages": ["https://a.example/"]})
    assert pages.status_code == 400
    assert c.patch(f"/api/apps/{app_id}", json={"repo": ""}).status_code == 422
    assert c.patch(f"/api/apps/{app_id}", json={"graphql_url": "/graphql"}).status_code == 400
    copy = c.post(f"/api/apps/{app_id}/duplicate", json={"url": "https://copy.example"})
    assert copy.status_code == 201
    assert copy.json()["repo"] == "owner/postboard" and copy.json()["pages"][0]["label"] == "Home"


def test_adding_an_address_makes_it_a_normal_app(db: Session) -> None:
    c = _admin()
    app_id = int(_repo_app(c)["id"])
    r = c.post(f"/api/apps/{app_id}/address", json={"url": "https://postboard.example"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["old_url"] is None and out["issues_moved"] == 0
    assert out["app"]["url"] == "https://postboard.example"
    assert out["app"]["host"] == "postboard.example"
    assert [p["url"] for p in out["app"]["pages"]] == ["https://postboard.example/"]
    assert c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).status_code == 201


def test_repo_only_apps_over_mcp(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    app_id = int(_repo_app(c)["id"])
    ok, apps = _call(mcp_http, token, "get_apps")
    assert ok
    brief = next(a for a in apps["apps"] if a["id"] == app_id)
    assert brief["url"] is None and brief["repo"] == "owner/postboard"
    ok, one = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and one["url"] is None
    ok, added = _call(mcp_http, token, "add_app", repo="owner/fromagent")
    assert ok and added["status"] == "pending"
    made = db.get(App, added["app_id"])
    assert made is not None and made.url is None and made.added_via == "mcp"
    ok, msg = _call(mcp_http, token, "add_app")
    assert not ok and "repo" in msg
    ok, msg = _call(mcp_http, token, "add_app", repo="owner/postboard")
    assert not ok and "already" in msg
