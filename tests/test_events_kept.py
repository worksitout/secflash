"""Tests that deleting an app for good keeps its activity history: the events stay, unlinked (app_id
null), with the app's name kept for the log's "deleted app (name)".

Uses: the API client. Used by: pytest.
"""

from sqlalchemy.orm import Session

from tests.helpers import client, setup_admin


def test_deleting_an_app_keeps_its_events_with_its_name(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": "https://shop.example", "name": "Shop"}).json()
    c.patch(f"/api/apps/{app['id']}", json={"scope_exclude": "/admin"})
    before = c.get("/api/events", params={"app_id": app["id"]}).json()
    assert {e["kind"] for e in before} >= {"app_added", "scope_changed"}
    assert all(e["app_name"] == "Shop" for e in before)

    assert c.delete(f"/api/apps/{app['id']}").status_code == 204  # to Trash: still linked
    assert c.get("/api/events", params={"app_id": app["id"]}).json()
    assert c.delete(f"/api/trash/app/{app['id']}").status_code == 204  # for good: unlinked
    after = c.get("/api/events").json()
    kept = [e for e in after if e["kind"] in ("app_added", "scope_changed", "app_removed")]
    assert {e["kind"] for e in kept} == {"app_added", "scope_changed", "app_removed"}
    assert all(e["app_id"] is None and e["app_name"] == "Shop" for e in kept)


def test_events_without_an_app_have_no_name(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.post("/api/auth/recovery-codes", json={"password": "wrong"})  # a login_failed event
    rows = c.get("/api/events", params={"kind": "login_failed"}).json()
    assert rows and all(e["app_id"] is None and e["app_name"] == "" for e in rows)
