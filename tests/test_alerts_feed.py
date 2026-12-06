"""Tests for the alerts feed filters: kind, app and unseen; paging past 500 with offset (the limit
is capped at 500); the unseen count and Mark all seen following the project (and the list's
filters) like the feed does.

Uses: app.models (Alert, App, Project), tests.helpers. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.models import Alert, App, Project
from app.services.projects import default_project
from tests.helpers import client, setup_admin


def _app(db: Session, name: str, project_id: int) -> App:
    a = App(project_id=project_id, name=name, url=f"https://{name}.example", host=f"{name}.example")
    db.add(a)
    db.flush()
    return a


def _alerts(db: Session, app: App, kind: str, n: int, seen: bool = False) -> None:
    for i in range(n):
        db.add(
            Alert(
                app_id=app.id,
                kind=kind,
                title=f"{kind} {i}",
                message="",
                seen_at=app.created_at if seen else None,
            )
        )


def test_feed_filters_by_kind_app_and_unseen(db: Session) -> None:
    c = client()
    setup_admin(c)
    pid = default_project(db).id
    shop, blog = _app(db, "shop", pid), _app(db, "blog", pid)
    _alerts(db, shop, "app_down", 2)
    _alerts(db, shop, "new_issue", 1, seen=True)
    _alerts(db, blog, "new_issue", 3)
    db.commit()

    kinds = c.get("/api/alerts", params={"kind": ["app_down"]}).json()
    assert [a["kind"] for a in kinds] == ["app_down", "app_down"]
    both = c.get("/api/alerts", params={"kind": ["app_down", "new_issue"]}).json()
    assert len(both) == 6
    mine = c.get("/api/alerts", params={"app_id": shop.id, "unseen": True}).json()
    assert {a["kind"] for a in mine} == {"app_down"}
    assert all(a["app_name"] == "shop" for a in mine)


def test_paging_past_500_uses_offset(db: Session) -> None:
    c = client()
    setup_admin(c)
    shop = _app(db, "shop", default_project(db).id)
    _alerts(db, shop, "new_issue", 530)
    db.commit()

    assert c.get("/api/alerts", params={"limit": 525}).status_code == 422
    first = c.get("/api/alerts", params={"limit": 500}).json()
    rest = c.get("/api/alerts", params={"limit": 500, "offset": 500}).json()
    assert len(first) == 500 and len(rest) == 30
    assert not {a["id"] for a in first} & {a["id"] for a in rest}
    assert c.get("/api/alerts", params={"offset": -1}).status_code == 422


def test_unseen_count_and_mark_all_seen_follow_the_project(db: Session) -> None:
    c = client()
    setup_admin(c)
    first = default_project(db)
    other = Project(name="Other")
    db.add(other)
    db.flush()
    shop, blog = _app(db, "shop", first.id), _app(db, "blog", other.id)
    _alerts(db, shop, "app_down", 2)
    _alerts(db, blog, "new_issue", 3)
    _alerts(db, blog, "app_down", 1)
    db.commit()

    assert c.get("/api/alerts/unseen-count").json() == {"count": 6}
    assert c.get("/api/alerts/unseen-count", params={"project_id": first.id}).json() == {"count": 2}
    assert c.get("/api/alerts/unseen-count", params={"project_id": other.id}).json() == {"count": 4}

    # Mark all seen on a filtered list only marks what that list shows.
    c.post("/api/alerts/seen-all", params={"project_id": other.id, "kind": ["new_issue"]})
    assert c.get("/api/alerts/unseen-count", params={"project_id": other.id}).json() == {"count": 1}
    assert c.get("/api/alerts/unseen-count", params={"project_id": first.id}).json() == {"count": 2}
    c.post("/api/alerts/seen-all")
    assert c.get("/api/alerts/unseen-count").json() == {"count": 0}
