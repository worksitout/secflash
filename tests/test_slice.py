"""End-to-end vertical slice: log in, add the fake app, the worker runs the headers check
through the queue, the finding shows up, gets fixed, comes back, and re-check works.

Uses: the api, worker.main.run_one, the fake test site. Used by: pytest.
"""

from sqlalchemy.orm import Session

from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.main import run_one


def _drain(db: Session) -> None:
    while run_one(db):
        pass


def test_add_app_scan_and_see_issue(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    r = c.post("/api/apps", json={"url": bad_app.url, "name": "Fake shop"})
    assert r.status_code == 201, r.text
    app = r.json()
    assert c.get("/api/scans", params={"app_id": app["id"]}).json() == []  # no scan on add
    started = c.post("/api/scans", json={"app_id": app["id"], "kind": "full"}).json()
    scans = c.get("/api/scans", params={"app_id": app["id"]}).json()
    assert scans[0]["id"] == started["id"]
    assert scans[0]["status"] == "queued" and scans[0]["trigger"] == "first"

    _drain(db)

    scan = c.get(f"/api/scans/{scans[0]['id']}").json()
    assert scan["status"] == "done", scan
    # the scan lists its jobs and what each check found
    assert {j["kind"] for j in scan["jobs"]} >= {"headers", "tls"}
    assert all(j["label"] and j["status"] == "done" for j in scan["jobs"])
    assert scan["summary"]["checks"]["headers"]["new"] >= 1
    issues = c.get("/api/issues", params={"app_id": app["id"]}).json()
    titles = {i["check_id"] for i in issues["items"]}
    assert "headers.no_https" in titles and "headers.csp_missing" in titles
    assert issues["items"][0]["severity"] == "critical"  # sorted most severe first

    one = issues["items"][0]
    detail = c.get(f"/api/issues/{one['id']}").json()
    assert detail["timeline"][0]["kind"] == "first_seen"
    assert detail["app_name"] == "Fake shop"

    counts = c.get(f"/api/apps/{app['id']}").json()["open_issues"]
    assert counts["critical"] >= 1

    results = c.get(f"/api/apps/{app['id']}/results").json()
    headers = next(r for r in results if r["source"] == "headers")
    assert headers["data"]["pages"][0]["status"] == 200

    # Ask for the whole log: the default page is the newest 50, and a full scan of the bad site
    # records more new_issue events than that, which would push app_added off the first page.
    events = {e["kind"] for e in c.get("/api/events", params={"limit": 500}).json()}
    assert {"app_added", "new_issue", "scan_finished"} <= events

    # Ignore needs a reason.
    assert c.patch(f"/api/issues/{one['id']}", json={"status": "ignored"}).status_code == 422
    r = c.patch(f"/api/issues/{one['id']}", json={"status": "ignored", "reason": "test site"})
    assert r.json()["status"] == "ignored"

    # Re-check runs only the headers check.
    csp = next(i for i in issues["items"] if i["check_id"] == "headers.csp_missing")
    r = c.post(f"/api/issues/{csp['id']}/recheck")
    assert r.status_code == 201 and r.json()["kind"] == "recheck"
    _drain(db)
    assert c.get(f"/api/scans/{r.json()['id']}").json()["status"] == "done"


def test_blocked_app_is_refused(db: Session) -> None:
    c = client()
    setup_admin(c)
    for url in ("http://127.0.0.1:5432", "http://169.254.169.254", "http://postgres", "file:///x"):
        r = c.post("/api/apps", json={"url": url})
        assert r.status_code == 422, url


def test_fixed_then_came_back(db: Session, allow_local: None) -> None:
    c = client()
    setup_admin(c)
    with FakeSite("bad") as bad:
        port = bad.port
        app = c.post("/api/apps", json={"url": bad.url}).json()
        c.post("/api/scans", json={"app_id": app["id"], "kind": "headers"})
        _drain(db)
    with FakeSite("good", port=port):
        c.post("/api/scans", json={"app_id": app["id"], "kind": "headers"})
        _drain(db)
    fixed = c.get("/api/issues", params={"app_id": app["id"], "status": "fixed"}).json()
    assert any(i["check_id"] == "headers.csp_missing" for i in fixed["items"])
    with FakeSite("bad", port=port):
        c.post("/api/scans", json={"app_id": app["id"], "kind": "headers"})
        _drain(db)
    csp = next(
        i
        for i in c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
        if i["check_id"] == "headers.csp_missing"
    )
    kinds = [e["kind"] for e in c.get(f"/api/issues/{csp['id']}").json()["timeline"]]
    assert kinds == ["first_seen", "fixed", "came_back"]


def test_pending_app_never_scans(db: Session) -> None:
    from app.models import App
    from app.services.projects import default_project
    from app.services.scans import ScanRefused, create_scan

    app = App(
        project_id=default_project(db).id,
        name="p",
        url="https://p.example",
        host="p.example",
        status="pending",
        added_via="mcp",
    )
    db.add(app)
    db.commit()
    try:
        create_scan(db, app)
        raise AssertionError("pending app was scanned")
    except ScanRefused:
        pass


def test_new_scan_runs_only_the_picked_checks(db: Session) -> None:
    from app.models import App
    from worker.main import queue_due_scans

    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": "https://picked.example"}).json()
    assert queue_due_scans(db) == 0  # never scanned: waits for a person to pick checks
    r = c.post("/api/scans", json={"app_id": app["id"], "kinds": ["headers", "tls", "headers"]})
    assert r.status_code == 201, r.text
    scan = c.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["kind"] == "custom" and scan["trigger"] == "first"
    assert sorted(j["kind"] for j in scan["jobs"]) == ["headers", "tls"]
    again = c.post("/api/scans", json={"app_id": app["id"], "kinds": ["tls"]}).json()
    assert again["trigger"] == "manual"
    assert c.post("/api/scans", json={"app_id": app["id"], "kinds": []}).status_code == 400
    bad = c.post("/api/scans", json={"app_id": app["id"], "kinds": ["nope"]})
    assert bad.status_code == 400
    assert db.get(App, app["id"]) is not None
