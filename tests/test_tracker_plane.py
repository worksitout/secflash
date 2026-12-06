"""Tests for the Plane backend of the issues sync, against a fake API: new, fixed, came back and
ignored; a deleted work item is gone; a bad key and a project it can't see are plain errors; the
project found by identifier or ID; a self-hosted address goes through the SSRF guard and a new
address forgets the key; no evidence or secret reaches a work item and site text stays text; the
Test button and the per-app picker.
Uses: respx, tests.tracker_fakes, tests.tracker_fakes_more, worker.jobs.trackers. Used by: pytest.
"""

import json
import socket
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App
from app.services.github_issues import tracker_links
from app.services.settings import is_set, set_setting
from tests.helpers import client, setup_admin
from tests.tracker_fakes import (
    EVIDENCE,
    SECRET_VALUE,
    add_finding,
    add_secret_finding,
    last_sync,
    sync_issues,
    tracker_issue,
)
from tests.tracker_fakes_more import (
    PLANE_KEY,
    PROJECT_ID,
    FakePlane,
    plane_settings,
    tracked,
)
from worker.jobs.trackers.base import TrackerError
from worker.jobs.trackers.connect import open_tracker


@pytest.fixture
def plane() -> Iterator[FakePlane]:
    with respx.mock(assert_all_called=False) as router:
        yield FakePlane(router)


def test_plane_new_fixed_came_back_and_ignored(db: Session, plane: FakePlane) -> None:
    app = tracked(db, "plane")
    f = add_finding(db, app)
    sync_issues(db, app)
    item = plane.items["wi-1"]
    assert item["name"].startswith("[SF-") and item["name"].endswith("on Shop")
    assert "<h3>What was found</h3>" in item["description_html"]
    assert "<ol><li><p>" in item["description_html"]
    m = tracker_issue(db, f)
    assert (m.tracker, m.repo, m.ref, m.key, m.number) == (
        "plane",
        f"api.plane.so/acme/{PROJECT_ID}",
        "wi-1",
        "SEC-1",
        1,
    )
    assert m.url == "https://app.plane.so/acme/browse/SEC-1/"
    assert plane.keys == {PLANE_KEY}

    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert item["moves"] == ["s-done"]
    assert "Fixed in SecFlash" in item["comments"][-1] and item["comments"][-1].startswith("<p>")

    f.status = "open"
    db.commit()
    sync_issues(db, app)
    assert item["moves"] == ["s-done", "s-back"]  # back to the backlog
    assert "Seen again in SecFlash" in item["comments"][-1]

    f.status = "ignored"
    db.commit()
    sync_issues(db, app)
    assert item["moves"][-1] == "s-cancel"
    assert last_sync(db, app)["error"] is None


def test_plane_deleted_work_item_is_gone(db: Session, plane: FakePlane) -> None:
    app = tracked(db, "plane")
    f = add_finding(db, app)
    sync_issues(db, app)
    del plane.items["wi-1"]
    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert tracker_issue(db, f).state == "gone"


def test_plane_project_by_id_and_a_bad_key(db: Session, plane: FakePlane) -> None:
    plane_settings(db, project=PROJECT_ID)
    with open_tracker(db, "plane") as t:
        assert t.prepare() == "Connected to Plane project Security (SEC)."
    plane.status = 401
    refused = pytest.raises(TrackerError, match="Plane refused the API key")
    with refused as caught, open_tracker(db, "plane") as t:
        t.prepare()
    assert PLANE_KEY not in str(caught.value)


def test_plane_project_it_cant_see(db: Session, plane: FakePlane) -> None:
    app = tracked(db, "plane")
    set_setting(db, "plane_project", "OPS")
    add_finding(db, app)
    sync_issues(db, app)
    assert "can't see project OPS" in last_sync(db, app)["error"]
    assert not plane.items


def test_no_evidence_or_secret_reaches_plane_and_html_is_text(
    db: Session, plane: FakePlane
) -> None:
    app = tracked(db, "plane")
    add_secret_finding(db, app)
    add_finding(db, app, n=2, summary='<img src=x onerror="alert(1)"> & more')
    sync_issues(db, app)
    sent = json.dumps(plane.items, ensure_ascii=False)
    assert SECRET_VALUE not in sent and EVIDENCE not in sent and PLANE_KEY not in sent
    assert "The value itself stays in SecFlash." in sent
    html = "".join(i["description_html"] for i in plane.items.values())
    assert "<img" not in html and "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html


def _dns(monkeypatch: pytest.MonkeyPatch, inside: str = "") -> None:
    real = socket.getaddrinfo

    def resolve(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        if not str(name).endswith(".example"):
            return real(name, port, *a, **kw)
        ip = "10.1.2.3" if name == inside else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def test_self_hosted_plane(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _dns(monkeypatch, inside="inside.acme.example")
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"plane_url": "https://inside.acme.example"})
    assert r.status_code == 400 and "public addresses" in r.json()["detail"]
    body = {
        "plane_url": "https://plane.acme.example",
        "plane_api_key": PLANE_KEY,
        "plane_workspace": "acme",
        "plane_project": "SEC",
    }
    assert c.put("/api/settings", json=body).status_code == 200
    with respx.mock(assert_all_called=False) as router:
        fake = FakePlane(router, "https://plane.acme.example/api/v1/workspaces/acme")
        r = c.post("/api/integrations/plane/test")
        assert r.json()["ok"] is True, r.json()
        assert fake.keys == {PLANE_KEY}
    # A saved address inside the network is refused again when used, before any request.
    set_setting(db, "plane_url", "https://10.0.0.5")
    db.commit()
    with respx.mock(assert_all_called=False) as router:
        calls = router.route().mock(return_value=httpx.Response(200))
        r = c.post("/api/integrations/plane/test")
        assert r.json()["ok"] is False and not calls.called
    # Another address without a new key: the key is forgotten.
    set_setting(db, "plane_url", "https://plane.acme.example")
    db.commit()
    assert c.put("/api/settings", json={"plane_url": ""}).status_code == 200
    db.expire_all()
    assert not is_set(db, "plane_api_key")


def test_app_picks_plane_and_the_link_shows(db: Session, plane: FakePlane) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    path = f"/api/apps/{app['id']}"
    r = c.patch(path, json={"issue_tracker": "plane", "github_issues": True})
    assert r.status_code == 422 and "Connect Plane first" in r.text
    plane_settings(db)
    db.commit()
    r = c.patch(path, json={"issue_tracker": "plane", "github_issues": True})
    assert r.status_code == 200 and r.json()["issue_tracker"] == "plane"
    r = c.post("/api/integrations/plane/test")
    assert r.json() == {
        "ok": True,
        "message": "Connected to Plane project Security (SEC).",
        "checks": [],
    }
    assert not plane.items  # the test opens nothing
    assert c.get("/api/settings").json()["secrets_set"]["plane_api_key"] is True
    assert PLANE_KEY not in c.get("/api/settings").text
    shop = db.get(App, app["id"])
    assert shop is not None
    f = add_finding(db, shop)
    sync_issues(db, shop)
    assert tracker_links(db, [f])[f.id]["key"] == "SEC-1"
