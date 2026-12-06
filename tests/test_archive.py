"""Tests for Archive: an archived app keeps its issues and reports and stops everything else
(scans refused through the gate, its running report cancelled), leaves the counts and shows only
in the Archived view; restoring returns it to the status it had; admins only; MCP can't archive.

Uses: tests.trash_helpers, app.services.app_gate. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.models import App, Scan
from app.services import app_gate
from tests.helpers import invite_user
from tests.trash_helpers import add_app, admin, row, with_history


def test_archive_keeps_history_and_stops_everything_else(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    with_history(db, app_id)
    running = Scan(app_id=app_id, kind="full", trigger="manual", status="queued")
    db.add(running)
    db.commit()
    r = c.post(f"/api/apps/{app_id}/archive")
    assert r.status_code == 200 and r.json()["status"] == "archived"
    assert c.get("/api/apps").json() == []
    assert [a["id"] for a in c.get("/api/apps?archived=true").json()] == [app_id]
    assert c.get(f"/api/issues?app_id={app_id}").json()["total"] == 1
    assert c.get("/api/issues").json()["total"] == 0
    assert row(db, Scan, running.id).status == "cancelled"  # type: ignore[union-attr]
    refused = c.post("/api/scans", json={"app_id": app_id, "kind": "headers"})
    assert refused.status_code == 400 and "archived" in refused.json()["detail"]
    shelved = row(db, App, app_id)
    assert isinstance(shelved, App) and app_gate.refusal(db, shelved) == "app is archived"
    assert app_gate.watched_apps(db) == []


def test_restoring_returns_the_app_to_the_status_it_had(db: Session) -> None:
    c = admin()
    paused, active = add_app(c, "paused"), add_app(c, "active")
    c.post(f"/api/apps/{paused}/pause")
    for app_id in (paused, active):
        assert c.post(f"/api/apps/{app_id}/archive").status_code == 200
        assert c.post(f"/api/apps/{app_id}/archive").status_code == 409  # already archived
    assert c.post(f"/api/apps/{paused}/unarchive").json()["status"] == "paused"
    assert c.post(f"/api/apps/{active}/unarchive").json()["status"] == "active"
    assert c.post(f"/api/apps/{active}/unarchive").status_code == 409  # not archived now
    assert {a["name"] for a in c.get("/api/apps").json()} == {"paused", "active"}


def test_an_archived_address_cannot_be_added_again(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    c.post(f"/api/apps/{app_id}/archive")
    r = c.post("/api/apps", json={"url": "https://shop.example"})
    assert r.status_code == 409 and "archived" in r.json()["detail"]


def test_only_admins_archive_and_a_pending_app_must_be_approved_first(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    member, _ = invite_user(c)
    assert member.post(f"/api/apps/{app_id}/archive").status_code == 403
    assert member.post(f"/api/apps/{app_id}/unarchive").status_code == 403
    shop = row(db, App, app_id)
    assert isinstance(shop, App)
    shop.status = "pending"
    db.commit()
    assert c.post(f"/api/apps/{app_id}/archive").status_code == 409
