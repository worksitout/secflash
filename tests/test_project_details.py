"""Tests for a project's description and colour, the pin (one per person, theirs alone), who may
change a project (anyone logged in; deleting stays admin only) and the numbers of the Projects
list (open issues by severity, 30-day uptime of its websites, newest report).

Uses: tests.helpers, tests.trash_helpers, app.models, app.services (findings, project_stats).
Used by: pytest.
"""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, User
from app.schemas.projects import COLORS
from app.services import project_stats
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, invite_user
from tests.trash_helpers import add_app, add_project, admin
from worker.jobs.uptime import endpoint_key


def _projects(c: TestClient) -> dict[int, dict[str, object]]:
    r = c.get("/api/projects")
    assert r.status_code == 200, r.text
    return {p["id"]: p for p in r.json()}


def _pinned(c: TestClient) -> list[int]:
    return [pid for pid, p in _projects(c).items() if p["pinned"]]


def _finding(check: str, severity: Severity) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=Category.security,
        severity=severity,
        title=check,
        location="https://x/",
    )


def test_a_project_has_a_description_and_a_colour(db: Session) -> None:
    c = admin()
    plain = c.post("/api/projects", json={"name": "Plain"})
    assert plain.status_code == 201, plain.text
    assert plain.json()["description"] == ""
    assert plain.json()["color"] == COLORS[plain.json()["id"] % len(COLORS)]
    assert plain.json()["pinned"] is False

    made = c.post(
        "/api/projects",
        json={"name": "Clients", "description": "  Sites we run for clients  ", "color": "pink"},
    ).json()
    assert (made["description"], made["color"]) == ("Sites we run for clients", "pink")

    # Each field changes on its own; the others stay.
    pid = made["id"]
    assert c.patch(f"/api/projects/{pid}", json={"color": "green"}).json()["color"] == "green"
    r = c.patch(f"/api/projects/{pid}", json={"description": "Client sites"}).json()
    assert (r["name"], r["description"], r["color"]) == ("Clients", "Client sites", "green")
    assert c.patch(f"/api/projects/{pid}", json={"name": "Customers"}).json()["name"] == "Customers"
    assert c.patch(f"/api/projects/{pid}", json={"description": ""}).json()["description"] == ""
    assert c.patch(f"/api/projects/{pid}", json={}).json()["name"] == "Customers"
    shown = _projects(c)[pid]
    assert (shown["name"], shown["description"], shown["color"]) == ("Customers", "", "green")


def test_project_fields_are_checked(db: Session) -> None:
    c = admin()
    pid = add_project(c, "Shop")
    add_project(c, "Blog")
    assert c.post("/api/projects", json={"name": "X", "color": "yellow"}).status_code == 422
    assert c.post("/api/projects", json={"name": "X", "description": "d" * 301}).status_code == 422
    assert c.patch(f"/api/projects/{pid}", json={"color": "#ff0000"}).status_code == 422
    assert c.patch(f"/api/projects/{pid}", json={"description": "d" * 301}).status_code == 422
    assert c.patch(f"/api/projects/{pid}", json={"name": " "}).status_code == 422
    assert c.patch(f"/api/projects/{pid}", json={"name": "blog"}).status_code == 409
    assert c.patch("/api/projects/999999", json={"color": "pink"}).status_code == 404
    assert _projects(c)[pid]["name"] == "Shop"


def test_pin_one_project_per_person(db: Session) -> None:
    c = admin()
    shop, blog = add_project(c, "Shop"), add_project(c, "Blog")
    assert _pinned(c) == []
    r = c.put(f"/api/projects/{shop}/pin")
    assert r.status_code == 200, r.text
    assert [p["id"] for p in r.json() if p["pinned"]] == [shop]
    assert c.put(f"/api/projects/{shop}/pin").status_code == 200  # twice is once
    # Pinning another moves the pin: there is one per person.
    assert c.put(f"/api/projects/{blog}/pin").status_code == 200
    assert _pinned(c) == [blog]
    # Unpinning a project that isn't the pinned one changes nothing.
    assert c.delete(f"/api/projects/{shop}/pin").status_code == 200
    assert _pinned(c) == [blog]
    assert [p["id"] for p in c.delete(f"/api/projects/{blog}/pin").json() if p["pinned"]] == []
    assert _pinned(c) == []
    assert c.put("/api/projects/999999/pin").status_code == 404


def test_pins_are_per_person_and_need_a_login(db: Session) -> None:
    c = admin()
    shop, blog = add_project(c, "Shop"), add_project(c, "Blog")
    member, _ = invite_user(c)
    assert member.put(f"/api/projects/{shop}/pin").status_code == 200
    assert c.put(f"/api/projects/{blog}/pin").status_code == 200
    assert _pinned(member) == [shop]
    assert _pinned(c) == [blog]
    assert member.delete(f"/api/projects/{blog}/pin").status_code == 200
    assert _pinned(c) == [blog]  # the member's unpin left the admin's pin alone
    anon = client()
    assert anon.put(f"/api/projects/{shop}/pin").status_code == 401
    assert anon.delete(f"/api/projects/{shop}/pin").status_code == 401
    assert anon.get("/api/projects/stats").status_code == 401


def test_a_pin_waits_in_trash_and_goes_with_the_project(db: Session) -> None:
    c = admin()
    add_project(c, "Keep")
    shop = add_project(c, "Shop")
    c.put(f"/api/projects/{shop}/pin")
    assert c.delete(f"/api/projects/{shop}").status_code == 204
    assert _pinned(c) == []
    assert c.put(f"/api/projects/{shop}/pin").status_code == 404  # not while it is in Trash
    assert c.post(f"/api/trash/project/{shop}/restore").status_code == 204
    assert _pinned(c) == [shop]
    # Deleted for good: the pin is cleared, the person stays.
    assert c.delete(f"/api/projects/{shop}").status_code == 204
    assert c.delete(f"/api/trash/project/{shop}").status_code == 204
    db.expire_all()
    assert [u.pinned_project_id for u in db.query(User)] == [None]


def test_a_member_changes_a_project_but_does_not_delete_it(db: Session) -> None:
    c = admin()
    add_project(c, "Keep")
    member, _ = invite_user(c)
    made = member.post("/api/projects", json={"name": "Shop", "description": "The store"})
    assert made.status_code == 201, made.text
    pid = made.json()["id"]
    r = member.patch(
        f"/api/projects/{pid}", json={"name": "Store", "description": "Ours", "color": "violet"}
    )
    assert r.status_code == 200, r.text
    assert (r.json()["name"], r.json()["description"], r.json()["color"]) == (
        "Store",
        "Ours",
        "violet",
    )
    assert member.get("/api/projects/stats").status_code == 200
    assert member.delete(f"/api/projects/{pid}").status_code == 403
    assert c.delete(f"/api/projects/{pid}").status_code == 204


def test_project_stats(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = admin()
    shop = add_app(c, "shop")  # lands in the default project
    first = c.get("/api/apps").json()[0]["project_id"]
    other = add_project(c, "Other")
    blog, docs = add_app(c, "blog", other), add_app(c, "docs", other)
    empty = add_project(c, "Empty")

    record_results(
        db,
        db.get(App, shop),
        "headers",
        [_finding("a", Severity.critical), _finding("b", Severity.medium)],
    )
    record_results(db, db.get(App, blog), "headers", [_finding("c", Severity.medium)])
    record_results(db, db.get(App, docs), "headers", [_finding("d", Severity.medium)])
    older, newer = datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 11, 9, tzinfo=UTC)
    for app_id, at in ((blog, older), (docs, newer)):
        app = db.get(App, app_id)
        assert app is not None
        app.last_scan_at = at
    db.commit()

    asked: list[list[str]] = []

    def fake_uptime(keys: list[str]) -> dict[str, float]:
        asked.append(keys)
        # Gatus watches the two apps of Other, not the shop.
        return {endpoint_key(blog): 1.0, endpoint_key(docs): 0.99}

    monkeypatch.setattr(project_stats, "uptime_30d", fake_uptime)
    r = c.get("/api/projects/stats")
    assert r.status_code == 200, r.text
    stats = {s["project_id"]: s for s in r.json()}
    assert sorted(asked[0]) == sorted(endpoint_key(a) for a in (shop, blog, docs))

    assert stats[first]["open_issues"] == {"critical": 1, "medium": 1, "info": 0}
    assert stats[first]["uptime_30d"] is None  # a website Gatus doesn't watch yet
    assert (stats[first]["websites"], stats[other]["websites"]) == (1, 2)
    assert stats[first]["last_report_at"] is None

    assert stats[other]["open_issues"] == {"critical": 0, "medium": 2, "info": 0}
    assert stats[other]["uptime_30d"] == pytest.approx(0.995)
    assert datetime.fromisoformat(stats[other]["last_report_at"]) == newer

    assert stats[empty] == {
        "project_id": empty,
        "open_issues": {"critical": 0, "medium": 0, "info": 0},
        "websites": 0,
        "uptime_30d": None,
        "last_report_at": None,
    }

    # An app in Trash is out of the numbers: its issues, its uptime and its report.
    assert c.delete(f"/api/apps/{docs}").status_code == 204
    after = {s["project_id"]: s for s in c.get("/api/projects/stats").json()}
    assert after[other]["open_issues"] == {"critical": 0, "medium": 1, "info": 0}
    assert after[other]["uptime_30d"] == pytest.approx(1.0)
    assert datetime.fromisoformat(after[other]["last_report_at"]) == older
