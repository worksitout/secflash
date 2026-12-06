"""Tests for the GitHub connection: the Test button, listing repos (homepage, empty flag),
connecting an app to a repo (checked against the token), disconnecting, and that the token never
shows in answers.

Uses: respx (GitHub's API mocked), the API client. Used by: pytest.
"""

import httpx
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.services.github import API
from tests.helpers import client, setup_admin

TOKEN = "github_pat_TESTTOKEN123"


def _connected() -> TestClient:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": TOKEN})
    return c


@respx.mock
def test_token_test_and_repo_list(db: Session) -> None:
    c = _connected()
    respx.get(f"{API}/user/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "full_name": "me/shop",
                    "default_branch": "main",
                    "private": True,
                    "homepage": "https://shop.example",
                    "size": 120,
                },
                {"full_name": "me/blog", "default_branch": "trunk", "private": False, "size": 0},
            ],
        )
    )
    r = c.post("/api/integrations/github/test")
    assert r.json()["ok"] is True and "2 repos" in r.json()["message"]
    assert TOKEN not in r.text
    repos = c.get("/api/github/repos").json()
    assert [x["full_name"] for x in repos] == ["me/shop", "me/blog"]
    # The website field on GitHub comes along for the dashboard's "Looks like this one".
    assert [x["homepage"] for x in repos] == ["https://shop.example", ""]
    # Size 0 (nothing pushed yet) is flagged so the pickers mark it and never suggest it.
    assert [x["empty"] for x in repos] == [False, True]
    auth = respx.calls[0].request.headers["Authorization"]
    assert auth == f"Bearer {TOKEN}"


@respx.mock
def test_bad_token_is_explained(db: Session) -> None:
    c = _connected()
    respx.get(f"{API}/user/repos").mock(return_value=httpx.Response(401, json={}))
    r = c.post("/api/integrations/github/test").json()
    assert r["ok"] is False and "isn't valid" in r["message"]
    assert c.get("/api/github/repos").status_code == 400


def test_no_token_yet(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.post("/api/integrations/github/test").json()["message"] == "Save a token first."
    r = c.get("/api/github/repos")
    assert r.status_code == 400 and "Integrations" in r.json()["detail"]


@respx.mock
def test_connect_and_disconnect_a_repo(db: Session) -> None:
    c = _connected()
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    respx.get(f"{API}/repos/me/shop").mock(
        return_value=httpx.Response(200, json={"full_name": "me/shop", "default_branch": "main"})
    )
    respx.get(f"{API}/repos/me/secret").mock(return_value=httpx.Response(404, json={}))
    r = c.patch(f"/api/apps/{app['id']}", json={"repo": "https://github.com/me/shop/"})
    assert r.status_code == 200 and r.json()["repo"] == "me/shop"
    r = c.patch(f"/api/apps/{app['id']}", json={"repo": "me/secret"})
    assert r.status_code == 422 and "can't see me/secret" in r.json()["detail"]
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": "not a repo"}).status_code == 422
    r = c.patch(f"/api/apps/{app['id']}", json={"repo_branch": "develop"})
    assert r.json()["repo_branch"] == "develop"
    # Branch names go into GitHub API paths: no traversal or option-like names.
    for bad in ("../../user", "--upload-pack=x", "a b"):
        r = c.patch(f"/api/apps/{app['id']}", json={"repo_branch": bad})
        assert r.status_code == 422, bad
    r = c.patch(f"/api/apps/{app['id']}", json={"repo_branch": "feature/login-v2"})
    assert r.json()["repo_branch"] == "feature/login-v2"
    r = c.patch(f"/api/apps/{app['id']}", json={"repo": ""})
    assert r.json()["repo"] is None and r.json()["repo_branch"] is None
