"""Tests for Bitbucket Cloud as a repo host, against a mocked Bitbucket API (answers shaped from
what api.bitbucket.org sends for a public workspace and from Atlassian's documentation; no real
account): listing a workspace's repos page by page, linking a repo, the archive download through
the safe unpacking (oversized, a refused token, the archive refusing a token the API accepted),
the commit poll, and that only Bitbucket's own hosts are ever asked.

Uses: respx (Bitbucket mocked), the API client, app.services (bitbucket, repo_hosts),
worker.jobs (code_archive, code_scan), worker.main, tests.test_gitlab (the archive helper).
Used by: pytest.
"""

import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App
from app.services.bitbucket import API, Bitbucket
from core.repo_hosts import RepoError
from tests.helpers import client, setup_admin
from tests.test_gitlab import _archive
from worker.jobs import code_archive
from worker.jobs.base import JobSkipped
from worker.jobs.code_scan import repo_source

TOKEN = "ATATT3xFfGF0TESTTOKEN"
EMAIL = "me@acme.example"
REPO = "acme/shop"
REPO_URL = f"{API}/repositories/{REPO}"
SHA = "d3614bdbe76a86ac070978384b4fd3cc90f86429"
ZIP_URL = f"https://bitbucket.org/{REPO}/get/{SHA}.zip"


def _repo(name: str = REPO, **kw: Any) -> dict[str, Any]:
    return {
        "type": "repository",
        "full_name": name,
        "slug": name.split("/")[1],
        "is_private": True,
        "mainbranch": {"name": "main", "type": "branch"},
        "size": 2849158,
        "website": None,
        "links": {"html": {"href": f"https://bitbucket.org/{name}"}},
        **kw,
    }


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    saved = {
        "bitbucket_token": TOKEN,
        "bitbucket_email": EMAIL,
        "bitbucket_workspace": "acme",
    }
    assert c.put("/api/settings", json=saved).status_code == 200
    return c


def _bitbucket(c: TestClient) -> dict[str, Any]:
    found: dict[str, Any] = next(h for h in c.get("/api/repos").json() if h["host"] == "bitbucket")
    return found


def test_listing_a_workspaces_repos(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert _bitbucket(c)["connected"] is False
    c.put("/api/settings", json={"bitbucket_token": TOKEN})
    assert "email and the workspace" in _bitbucket(c)["error"]  # no call is made without them
    bad = c.put("/api/settings", json={"bitbucket_workspace": "acme/../x"})
    assert bad.status_code == 400 and "workspace" in bad.json()["detail"]
    c.put("/api/settings", json={"bitbucket_email": EMAIL, "bitbucket_workspace": "acme"})
    with respx.mock(assert_all_called=False) as router:
        second = f"{API}/repositories/acme?pagelen=100&page=2"

        def page(request: httpx.Request) -> httpx.Response:
            if request.url.params.get("page") == "2":
                # A next link that leaves Bitbucket's API is never followed.
                body = {
                    "values": [_repo("acme/new", mainbranch=None)],
                    "next": "https://evil.example/x",
                }
                return httpx.Response(200, json=body)
            body = {"values": [_repo(), _repo("acme/site", is_private=False)], "next": second}
            return httpx.Response(200, json=body)

        listed = router.get(f"{API}/repositories/acme").mock(side_effect=page)
        evil = router.route(host="evil.example").mock(return_value=httpx.Response(200, json={}))
        got = _bitbucket(c)
        assert got["error"] is None
        assert [(r["full_name"], r["private"], r["empty"]) for r in got["repos"]] == [
            (REPO, True, False),
            ("acme/site", False, False),
            ("acme/new", True, True),
        ]
        first = listed.calls[0].request
        basic = base64.b64encode(f"{EMAIL}:{TOKEN}".encode()).decode()
        assert first.headers["authorization"] == f"Basic {basic}"
        assert first.url.params["role"] == "member"
        assert not evil.called and TOKEN not in str(got)
        r = c.post("/api/integrations/bitbucket/test").json()
        assert (
            r["ok"] is True
            and r["message"] == "Works. The token can read 3 repos on bitbucket.org."
        )


def test_a_refused_token_says_so(db: Session) -> None:
    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        listed = router.get(f"{API}/repositories/acme")
        listed.mock(return_value=httpx.Response(401, json={"type": "error"}))
        assert "isn't valid or has expired" in _bitbucket(c)["error"]
        r = c.post("/api/integrations/bitbucket/test").json()
        assert r["ok"] is False and TOKEN not in str(r)
        listed.mock(return_value=httpx.Response(403, json={"type": "error"}))
        assert (
            "read:repository:bitbucket"
            in c.post("/api/integrations/bitbucket/test").json()["message"]
        )
        listed.mock(return_value=httpx.Response(404, json={"type": "error"}))
        assert "no workspace acme" in c.post("/api/integrations/bitbucket/test").json()["message"]
        listed.mock(return_value=httpx.Response(302, headers={"location": "https://evil.example"}))
        assert "redirect" in c.post("/api/integrations/bitbucket/test").json()["message"]


def _linked(c: TestClient, router: respx.Router) -> int:
    router.get(REPO_URL).mock(return_value=httpx.Response(200, json=_repo()))
    app_id = int(c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    r = c.patch(
        f"/api/apps/{app_id}",
        json={"repo": f"https://bitbucket.org/{REPO}", "repo_host": "bitbucket"},
    )
    assert r.status_code == 200, r.text
    assert (r.json()["repo"], r.json()["repo_host"]) == (REPO, "bitbucket")
    assert r.json()["repo_url"] == f"https://bitbucket.org/{REPO}"
    return app_id


def _ctx(db: Session, app_id: int) -> Any:
    return SimpleNamespace(db=db, app=db.get(App, app_id), job=SimpleNamespace(payload={}))


def _mock_code(router: respx.Router, archive: httpx.Response) -> respx.Route:
    router.get(f"{REPO_URL}/refs/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main", "target": {"hash": SHA}})
    )
    return router.get(ZIP_URL).mock(return_value=archive)


def test_linking_a_repo_and_scanning_its_archive(db: Session, tmp_path: Path) -> None:
    c = _admin()
    zipped = _archive({"src/app.py": "print('hi')\n"}, top="acme-shop-d3614bdbe76a")
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        router.get(f"{API}/repositories/acme/gone").mock(return_value=httpx.Response(404, json={}))
        r = c.patch(f"/api/apps/{app_id}", json={"repo": "acme/gone", "repo_host": "bitbucket"})
        assert r.status_code == 422 and "can't see acme/gone" in r.json()["detail"]
        r = c.patch(
            f"/api/apps/{app_id}", json={"repo": "acme/group/shop", "repo_host": "bitbucket"}
        )
        assert r.status_code == 422 and "workspace/repo" in r.json()["detail"]
        got = _mock_code(router, httpx.Response(200, content=zipped))
        source = repo_source(_ctx(db, app_id))
        assert isinstance(source, code_archive.ArchiveSource)
        root, ref = source.fetch(tmp_path / "work" / "repo")
        assert got.calls[0].request.headers["authorization"].startswith("Basic ")
    assert ref == SHA and (root / "src" / "app.py").is_file()
    assert not (root / "passwd").exists()  # the symlink was left out
    assert source.result(ref)["host"] == "bitbucket"
    from core.findings import Category, FindingIn, Severity

    f = FindingIn(
        check_id="code.pattern.x",
        category=Category.code,
        severity=Severity.medium,
        title="t",
        location=f"{REPO}/src/app.py:4",
        summary="s",
        evidence={"link": f"https://github.com/{REPO}/blob/{SHA}/src/app.py#L4-L6"},
        fix="f",
    )
    assert source.tidy([f])[0].evidence["link"] == (
        f"https://bitbucket.org/{REPO}/src/{SHA}/src/app.py#lines-4:6"
    )


def test_archive_refusals_end_the_scan_in_plain_words(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        archive = _mock_code(router, httpx.Response(200, content=b"PK" + b"0" * 5000))
        source = repo_source(_ctx(db, app_id))
        monkeypatch.setattr(code_archive, "MAX_ARCHIVE_BYTES", 1000)
        with pytest.raises(JobSkipped, match="as an archive"):
            source.fetch(tmp_path / "a" / "repo")
        assert not (tmp_path / "a" / "archive.zip").exists()
        # The API took the token and the archive didn't: named as Bitbucket's known limit.
        archive.mock(return_value=httpx.Response(401, text="Unauthorized"))
        with pytest.raises(JobSkipped, match="BCLOUD-23783") as err:
            source.fetch(tmp_path / "b" / "repo")
        assert TOKEN not in str(err.value)
        archive.mock(return_value=httpx.Response(302, headers={"location": "https://evil.example"}))
        with pytest.raises(JobSkipped, match="redirect"):
            source.fetch(tmp_path / "c" / "repo")
        # Before any download: a refused token, a branch that is gone, an empty repo.
        router.get(f"{REPO_URL}/refs/branches/main").mock(return_value=httpx.Response(404, json={}))
        with pytest.raises(JobSkipped, match="has no branch main"):
            repo_source(_ctx(db, app_id))
        router.get(REPO_URL).mock(return_value=httpx.Response(200, json=_repo(mainbranch=None)))
        with pytest.raises(JobSkipped, match="This repo is empty"):
            repo_source(_ctx(db, app_id))
        router.get(REPO_URL).mock(return_value=httpx.Response(401, json={}))
        with pytest.raises(JobSkipped, match="isn't valid"):
            repo_source(_ctx(db, app_id))


def test_new_commit_triggers_a_code_scan(db: Session) -> None:
    from worker.main import poll_repo_commits

    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        branch = router.get(f"{REPO_URL}/refs/branches/main")
        branch.mock(
            return_value=httpx.Response(200, json={"name": "main", "target": {"hash": SHA}})
        )
        app = db.get(App, app_id)
        assert app is not None
        app.repo_last_sha = SHA
        db.commit()
        assert poll_repo_commits(db) == 0  # same commit
        newer = {"name": "main", "target": {"hash": "c" * 40}}
        branch.mock(return_value=httpx.Response(200, json=newer))
        assert poll_repo_commits(db) == 1
        assert c.get("/api/scans", params={"app_id": app_id}).json()[0]["trigger"] == "commit"


def test_only_bitbuckets_own_hosts_are_asked() -> None:
    bb = Bitbucket(EMAIL, TOKEN, "acme")
    with respx.mock(assert_all_called=False) as router:
        other = router.route(host="evil.example").mock(return_value=httpx.Response(200, json={}))
        with bb._client() as c, pytest.raises(Exception, match="outside this check's hosts"):
            c.get("https://evil.example/2.0/repositories/acme")
        assert not other.called
    with pytest.raises(RepoError, match="isn't one"):
        bb.download(REPO, "main; rm -rf", Path("x.zip"), 10)
