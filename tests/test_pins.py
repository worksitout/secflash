"""Tests for pinned apps: a person pins and unpins an app for themselves (member or admin), the
list is theirs alone, an archived app can be pinned, an app in Trash can't and leaves the list
until it is restored, and the pin goes with the app when it is deleted for good. Not over MCP.

Uses: tests.trash_helpers, tests.helpers, app.models. Used by: pytest.
"""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AppPin
from tests.helpers import client, invite_user
from tests.trash_helpers import add_app, admin


def _pins(c: TestClient) -> list[int]:
    r = c.get("/api/pins")
    assert r.status_code == 200, r.text
    return list(r.json()["app_ids"])


def test_pin_and_unpin(db: Session) -> None:
    c = admin()
    shop, blog = add_app(c, "shop"), add_app(c, "blog")
    assert _pins(c) == []
    assert c.put(f"/api/pins/apps/{blog}").json() == {"app_ids": [blog]}
    assert c.put(f"/api/pins/apps/{blog}").json() == {"app_ids": [blog]}  # twice is once
    assert c.put(f"/api/pins/apps/{shop}").json() == {"app_ids": [blog, shop]}
    assert c.delete(f"/api/pins/apps/{blog}").json() == {"app_ids": [shop]}
    assert c.delete(f"/api/pins/apps/{blog}").json() == {"app_ids": [shop]}  # not pinned: no error
    assert _pins(c) == [shop]
    assert c.put("/api/pins/apps/999999").status_code == 404


def test_pins_are_per_person_and_need_a_login(db: Session) -> None:
    c = admin()
    shop, blog = add_app(c, "shop"), add_app(c, "blog")
    member, _ = invite_user(c)
    assert member.put(f"/api/pins/apps/{shop}").status_code == 200
    assert c.put(f"/api/pins/apps/{blog}").status_code == 200
    assert _pins(member) == [shop]
    assert _pins(c) == [blog]
    assert member.delete(f"/api/pins/apps/{blog}").json() == {"app_ids": [shop]}
    assert _pins(c) == [blog]  # the member's unpin left the admin's pin alone
    # The app lists themselves are the same for everyone, pinned or not.
    assert [a["id"] for a in c.get("/api/apps").json()] == [
        a["id"] for a in member.get("/api/apps").json()
    ]
    anon = client()
    assert anon.get("/api/pins").status_code == 401
    assert anon.put(f"/api/pins/apps/{shop}").status_code == 401


def test_an_archived_app_keeps_its_pin_and_can_be_pinned(db: Session) -> None:
    c = admin()
    shop, blog = add_app(c, "shop"), add_app(c, "blog")
    c.put(f"/api/pins/apps/{shop}")
    for app_id in (shop, blog):
        assert c.post(f"/api/apps/{app_id}/archive").status_code == 200
    assert _pins(c) == [shop]
    assert c.put(f"/api/pins/apps/{blog}").json() == {"app_ids": [shop, blog]}


def test_an_app_in_trash_cannot_be_pinned_and_its_pin_waits(db: Session) -> None:
    c = admin()
    shop, blog = add_app(c, "shop"), add_app(c, "blog")
    c.put(f"/api/pins/apps/{shop}")
    for app_id in (shop, blog):
        assert c.delete(f"/api/apps/{app_id}").status_code == 204
    assert _pins(c) == []
    assert c.put(f"/api/pins/apps/{blog}").status_code == 404
    assert c.post(f"/api/trash/app/{shop}/restore").status_code == 204
    assert _pins(c) == [shop]
    # Unpinning works on an app in Trash, and deleting the app for good takes its pin along.
    c.put(f"/api/pins/apps/{blog}")
    c.delete(f"/api/apps/{shop}")
    assert c.delete(f"/api/pins/apps/{shop}").json() == {"app_ids": []}
    assert c.post(f"/api/trash/app/{shop}/restore").status_code == 204
    assert _pins(c) == []
    c.put(f"/api/pins/apps/{shop}")
    c.delete(f"/api/apps/{shop}")
    assert c.delete(f"/api/trash/app/{shop}").status_code == 204
    count = select(func.count()).select_from(AppPin)
    assert db.scalar(count.execution_options(include_trashed=True)) == 0


def test_pins_are_not_an_mcp_tool() -> None:
    """No MCP tool reads or writes pins: nothing in the MCP code names the table."""
    root = Path(__file__).resolve().parents[1] / "api" / "app"
    sources = [*(root / "mcptools").glob("*.py"), root / "mcp_server.py"]
    assert sources and not [p.name for p in sources if "AppPin" in p.read_text(encoding="utf-8")]
