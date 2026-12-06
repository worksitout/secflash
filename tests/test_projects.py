"""Tests for projects: create, rename, delete rules, apps landing in a project or the default,
moving apps, and the project filter on apps, issues, scans, alerts and Home.

Uses: the API client, app.services.findings. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.models import App
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _finding(check: str) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=Category.security,
        severity=Severity.critical,
        title=check,
        location="https://x/",
    )


def test_projects_and_their_rules(db: Session) -> None:
    c = client()
    setup_admin(c)
    first = c.post("/api/apps", json={"url": "https://first.example"}).json()
    projects = c.get("/api/projects").json()
    assert [p["name"] for p in projects] == ["My apps"]  # created for the first app
    assert first["project_id"] == projects[0]["id"] and projects[0]["app_count"] == 1

    cc = c.post("/api/projects", json={"name": "Greenleaf"}).json()
    assert c.post("/api/projects", json={"name": "greenleaf"}).status_code == 409
    assert c.post("/api/projects", json={"name": " "}).status_code == 422
    r = c.patch(f"/api/projects/{cc['id']}", json={"name": "GreenLeaf"})
    assert r.json()["name"] == "GreenLeaf"

    app = c.post("/api/apps", json={"url": "https://grammar.example", "project_id": cc["id"]})
    assert app.json()["project_id"] == cc["id"]
    assert (
        c.post("/api/apps", json={"url": "https://x.example", "project_id": 999}).status_code == 422
    )

    # Deleting a project moves it to Trash with its app; restoring brings both back.
    assert c.delete(f"/api/projects/{cc['id']}").status_code == 204
    assert [a["id"] for a in c.get("/api/apps").json()] == [first["id"]]
    assert c.post(f"/api/trash/project/{cc['id']}/restore").status_code == 204
    assert len(c.get("/api/apps").json()) == 2
    my_apps = projects[0]["id"]
    moved = c.patch(f"/api/apps/{app.json()['id']}", json={"project_id": my_apps}).json()
    assert moved["project_id"] == my_apps
    assert c.delete(f"/api/projects/{cc['id']}").status_code == 204
    assert c.delete(f"/api/projects/{my_apps}").status_code == 409  # never delete the last one


def test_lists_filter_by_project(db: Session) -> None:
    c = client()
    setup_admin(c)
    shop = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    other = c.post("/api/projects", json={"name": "Other"}).json()
    blog = c.post("/api/apps", json={"url": "https://blog.example", "project_id": other["id"]})
    blog_id = blog.json()["id"]
    for app_id in (shop["id"], blog_id):
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]})
    record_results(db, db.get(App, shop["id"]), "headers", [_finding("a")])
    record_results(db, db.get(App, blog_id), "headers", [_finding("b")])
    db.commit()

    def ids(path: str, key: str = "id", **params: int) -> list[int]:
        body = c.get(path, params=params).json()
        rows = body["items"] if isinstance(body, dict) and "items" in body else body
        return sorted(r[key] for r in rows)

    assert ids("/api/apps", project_id=other["id"]) == [blog_id]
    assert ids("/api/issues", "app_id", project_id=other["id"]) == [blog_id]
    assert ids("/api/scans", "app_id", project_id=other["id"]) == [blog_id]
    assert len(ids("/api/scans", "app_id")) == 2  # all projects
    home = c.get("/api/home", params={"project_id": other["id"]}).json()
    assert [a["app"]["id"] for a in home["apps"]] == [blog_id]
    assert [f["app_id"] for f in home["top_fixes"]] == [blog_id]


def test_add_app_takes_a_name_or_uses_the_host(db: Session) -> None:
    c = client()
    setup_admin(c)
    named = c.post("/api/apps", json={"url": "https://shop.example", "name": "  Shop  "}).json()
    assert named["name"] == "Shop"
    plain = c.post("/api/apps", json={"url": "https://blog.example", "name": ""}).json()
    assert plain["name"] == "blog.example"
    too_long = c.post("/api/apps", json={"url": "https://x.example", "name": "n" * 256})
    assert too_long.status_code == 422
    # A name never gets an address past the target guard.
    local = c.post("/api/apps", json={"url": "http://127.0.0.1", "name": "Local"})
    assert local.status_code == 422
