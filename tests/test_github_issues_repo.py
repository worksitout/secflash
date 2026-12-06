"""Tests for GitHub Issues as a tracker with a repo of its own (apps.issues_repo) and its Test
button, against a mocked GitHub API: an app with no linked repo opens, closes and reopens issues
in the picked repo; a public one is refused; unlinking the code repo leaves the sync on; a
finding shows the link of its app's tracker only; the Test button reads, never writes.

Uses: respx (GitHub mocked), the API client, tests.test_github_issues (the fake GitHub),
worker.jobs.github_issues. Used by: pytest.
"""

from collections.abc import Iterator

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, GithubIssue
from app.services.github import API
from app.services.projects import default_project
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from tests.test_github_issues import BASE, REPO, TOKEN, FakeGitHub, _finding, _mapping, _sync

CODE_REPO = "me/shop-code"


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeGitHub(router)


def _zip_app(db: Session) -> App:
    """An app with no linked repo, its issues going to REPO."""
    set_setting(db, "github_token", TOKEN)
    app = App(
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        project_id=default_project(db).id,
        issues_repo=REPO,
        github_issues=True,
    )
    db.add(app)
    db.commit()
    return app


def test_create_close_and_reopen_in_the_picked_repo(db: Session, gh: FakeGitHub) -> None:
    app = _zip_app(db)
    f = _finding(db, app)
    _sync(db, app)
    assert gh.issues[1]["state"] == "open"
    m = _mapping(db, f)
    assert (m.tracker, m.repo, m.number) == ("github", REPO, 1)

    f.status = "fixed"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "closed" and gh.issues[1]["reasons"] == ["completed"]

    f.status = "open"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "open" and gh.issues[1]["reasons"][-1] == "reopened"
    assert db.query(GithubIssue).count() == 1


def test_picking_the_repo_over_the_api(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": TOKEN})
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    url = f"/api/apps/{app['id']}"
    with respx.mock(assert_all_called=False) as router:
        repo = router.get(BASE)
        repo.mock(return_value=httpx.Response(200, json={"full_name": REPO, "private": False}))
        r = c.patch(url, json={"issues_repo": f"https://github.com/{REPO}", "github_issues": True})
        assert r.status_code == 422 and "is public" in r.json()["detail"]
        repo.mock(return_value=httpx.Response(200, json={"full_name": REPO, "private": True}))
        r = c.patch(url, json={"issues_repo": REPO, "github_issues": True})
        assert r.status_code == 200, r.text
        assert (r.json()["issues_repo"], r.json()["github_issues"]) == (REPO, True)
        # No repo left to open issues in while it is on: refused, nothing changes.
        r = c.patch(url, json={"issues_repo": ""})
        assert r.status_code == 422 and "Link a GitHub repo first" in r.json()["detail"]
        assert c.get(url).json()["issues_repo"] == REPO
        router.get(f"{API}/repos/me/gone").mock(return_value=httpx.Response(404, json={}))
        r = c.patch(url, json={"issues_repo": "me/gone"})
        assert r.status_code == 422 and "can't see me/gone" in r.json()["detail"]


def test_unlinking_the_code_repo_keeps_a_sync_with_its_own_repo(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": TOKEN})
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    url = f"/api/apps/{app['id']}"
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE).mock(
            return_value=httpx.Response(200, json={"full_name": REPO, "private": True})
        )
        router.get(f"{API}/repos/{CODE_REPO}").mock(
            return_value=httpx.Response(
                200, json={"full_name": CODE_REPO, "default_branch": "main", "private": False}
            )
        )
        assert c.patch(url, json={"repo": CODE_REPO}).status_code == 200
        r = c.patch(url, json={"issues_repo": REPO, "github_issues": True})
        assert r.status_code == 200, r.text  # the code repo is public; the issues repo isn't
        r = c.patch(url, json={"repo": ""})
        assert r.json()["github_issues"] is True and r.json()["issues_repo"] == REPO


def test_a_finding_shows_its_apps_tracker_only(db: Session, gh: FakeGitHub) -> None:
    app = _zip_app(db)
    f = _finding(db, app)
    _sync(db, app)
    c = client()
    setup_admin(c)
    assert c.get(f"/api/issues/{f.id}").json()["github_issue"] == {
        "number": 1,
        "url": f"https://github.com/{REPO}/issues/1",
    }
    c.put("/api/settings", json={"linear_api_key": "lin_api_X", "linear_team_id": "ENG"})
    r = c.patch(f"/api/apps/{app.id}", json={"issue_tracker": "linear", "github_issues": False})
    assert r.status_code == 200, r.text
    one = c.get(f"/api/issues/{f.id}").json()
    assert one.get("github_issue") is None and one.get("tracker_issue") is None


def test_the_test_button_reads_and_never_writes(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.post("/api/integrations/github-issues/test").json()
    assert r["ok"] is False and "Connect GitHub first" in r["message"]
    c.put("/api/settings", json={"github_token": TOKEN})
    repos = [
        {"full_name": "me/site", "private": False, "size": 3},
        {"full_name": REPO, "private": True, "size": 3},
        {"full_name": "me/api", "private": True, "size": 3},
    ]
    with respx.mock(assert_all_called=False) as router:
        listed = router.get(f"{API}/user/repos")
        issues = router.get(f"{BASE}/issues")
        listed.mock(return_value=httpx.Response(200, json=repos[:1]))
        r = c.post("/api/integrations/github-issues/test").json()
        assert r["ok"] is False and "no private repo" in r["message"]

        listed.mock(return_value=httpx.Response(200, json=repos))
        issues.mock(return_value=httpx.Response(403, json={"message": "Resource not accessible"}))
        r = c.post("/api/integrations/github-issues/test").json()
        assert r["ok"] is False and "Issues → Read and write" in r["message"]

        issues.mock(return_value=httpx.Response(200, json=[]))
        r = c.post("/api/integrations/github-issues/test").json()
        assert r["ok"] is True
        assert (
            r["message"] == f"Works. The token reads issues in {REPO} and sees 1 more private repo."
        )
        assert TOKEN not in str(r)
        assert {call.request.method for call in router.calls} == {"GET"}

        listed.mock(return_value=httpx.Response(401, json={}))
        r = c.post("/api/integrations/github-issues/test").json()
        assert r["ok"] is False and "isn't valid" in r["message"]
