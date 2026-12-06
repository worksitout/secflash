"""Tests for the tracker settings around the sync: the keys stay secret, the test buttons, the
per-app picker (admins only, one tracker) and the links and MCP-facing fields.
Uses: respx, the API client, tests.tracker_fakes. Used by: pytest.
"""

import json
from collections.abc import Iterator

import pytest
import respx
from sqlalchemy.orm import Session

from app.services.github_issues import apply_settings, settings_out, tracker_links
from app.services.settings import SECRET_KEYS, get_setting
from tests.helpers import client, setup_admin
from tests.tracker_fakes import (
    JIRA_TOKEN,
    LINEAR_KEY,
    SITE,
    FakeLinear,
    add_finding,
    linear_settings,
    sync_issues,
    tracked_app,
)
from worker.jobs.trackers.base import TrackerError


@pytest.fixture
def linear() -> Iterator[FakeLinear]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeLinear(router)


def test_keys_are_secret_settings(db: Session) -> None:
    assert {"linear_api_key", "jira_api_token"} <= SECRET_KEYS
    linear_settings(db)
    db.commit()
    assert get_setting(db, "linear_api_key") == LINEAR_KEY
    assert not any(LINEAR_KEY in str(v) for v in settings_out(tracked_app(db, "linear")).values())


def test_settings_route_masks_the_keys_and_refuses_a_bad_site(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"jira_site": "https://evil.example"})
    assert r.status_code == 400
    r = c.put(
        "/api/settings",
        json={"jira_site": SITE, "jira_api_token": JIRA_TOKEN, "linear_api_key": LINEAR_KEY},
    )
    assert r.status_code == 200
    assert JIRA_TOKEN not in r.text and LINEAR_KEY not in r.text
    assert r.json()["secrets_set"]["jira_api_token"] is True
    assert r.json()["values"]["jira_site"] == SITE


def test_test_buttons(db: Session, linear: FakeLinear) -> None:
    linear_settings(db)
    db.commit()
    c = client()
    setup_admin(c)
    r = c.post("/api/integrations/linear/test")
    assert r.json()["ok"] is True
    assert r.json()["message"] == "Connected to team Engineering (ENG)."
    assert not linear.issues
    r = c.post("/api/integrations/jira/test")
    assert r.json() == {
        "ok": False,
        "message": "Connect Jira first: Integrations → Jira.",
        "checks": [],
    }


def test_app_picks_one_tracker(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app = admin.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert app["issue_tracker"] == "github"
    path = f"/api/apps/{app['id']}"
    r = admin.patch(path, json={"issue_tracker": "linear", "github_issues": True})
    assert r.status_code == 422 and "Connect Linear first" in r.text
    assert admin.get(path).json()["issue_tracker"] == "github"
    assert admin.patch(path, json={"issue_tracker": "trello"}).status_code == 422
    admin.put("/api/settings", json={"linear_api_key": LINEAR_KEY, "linear_team_id": "ENG"})
    r = admin.patch(
        path,
        json={
            "issue_tracker": "linear",
            "github_issues": True,
            "github_issues_min_severity": "medium",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["issue_tracker"] == "linear" and r.json()["github_issues"] is True
    # Unlinking a repo stops a GitHub sync, not this one.
    assert admin.patch(path, json={"repo": ""}).json()["github_issues"] is True
    r = admin.patch(path, json={"issue_tracker": "github", "github_issues": False})
    assert r.status_code == 200 and r.json()["issue_tracker"] == "github"


def test_mcp_cant_flip_a_tracker_it_doesnt_know(db: Session) -> None:
    app = tracked_app(db, "linear")
    with pytest.raises(TrackerError, match="sends issues to Linear"):
        apply_settings(db, app, False, None, actor="mcp")
    assert app.github_issues is True


def test_mcp_fields_show_the_tracker_and_no_keys(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    f = add_finding(db, app)
    sync_issues(db, app)
    out = settings_out(app)
    assert out["tracker"] == "linear" and out["enabled"] is True
    assert out["last_sync"]["opened"] == 1
    assert LINEAR_KEY not in json.dumps(out)
    assert tracker_links(db, [f]) == {
        f.id: {
            "tracker": "linear",
            "key": "ENG-1",
            "url": "https://linear.app/acme/issue/ENG-1",
        }
    }
    app.issue_tracker = "github"
    db.commit()
    assert tracker_links(db, [f]) == {}  # only the tracker the app uses now


def test_issue_api_shows_the_link(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    f = add_finding(db, app)
    sync_issues(db, app)
    c = client()
    setup_admin(c)
    one = c.get(f"/api/issues/{f.id}").json()
    listed = c.get("/api/issues").json()["items"]
    link = {
        "tracker": "linear",
        "key": "ENG-1",
        "url": "https://linear.app/acme/issue/ENG-1",
    }
    assert one["tracker_issue"] == link and one["github_issue"] is None
    assert listed[0]["tracker_issue"] == link
