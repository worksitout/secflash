"""Tests for GitLab as a repo host, against a mocked GitLab API (answers shaped from GitLab's REST
documentation; no real account): the link shape per host, listing projects, linking a project to
an app, the archive download through the safe unpacking (a symlink left out, an oversized archive
and a refused token end the scan in plain words), the commit poll, what stays GitHub-only, and
that a self-hosted address pointing at a private or local address is refused by the SSRF guard
when it is saved and again when it is used.

Uses: respx (GitLab mocked), the API client, core.repo_hosts, app.services (gitlab, repo_hosts),
worker.jobs (code_archive, code_scan), worker.main. Used by: pytest.
"""

import io
import socket
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App
from app.services.repo_hosts import backend
from app.services.settings import is_set, set_setting
from core.repo_hosts import (
    RepoError,
    RepoHostInvalid,
    clean_gitlab_url,
    host,
    rehost,
)
from tests.helpers import client, setup_admin
from worker.jobs import code_archive
from worker.jobs.base import JobSkipped
from worker.jobs.code_scan import repo_source

TOKEN = "glpat-TESTTOKEN123456"
API = "https://gitlab.com/api/v4"
REPO = "acme/web/shop"
PROJECT = f"{API}/projects/acme%2Fweb%2Fshop"
SHA = "8b8786b6641b258f5f8770d5d0d3c5f35a5f4598"


def _project(name: str = REPO, **kw: Any) -> dict[str, Any]:
    return {
        "id": 7,
        "path_with_namespace": name,
        "default_branch": "main",
        "visibility": "private",
        "web_url": f"https://gitlab.com/{name}",
        "empty_repo": False,
        **kw,
    }


def _archive(files: dict[str, str], top: str = f"shop-main-{SHA}") -> bytes:
    """A zip as GitLab sends it: everything under one folder, plus a symlink entry."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(f"{top}/{name}", text)
        link = zipfile.ZipInfo(f"{top}/passwd")
        link.external_attr = 0o120777 << 16  # a symbolic link to /etc/passwd
        z.writestr(link, "/etc/passwd")
    return buf.getvalue()


def _dns(monkeypatch: pytest.MonkeyPatch, inside: str = "") -> None:
    """Names under .example resolve to a public address, `inside` to a private one; everything
    else (the test database) resolves as it really does."""
    real = socket.getaddrinfo

    def resolve(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        if not str(name).endswith(".example"):
            return real(name, port, *a, **kw)
        ip = "10.1.2.3" if name == inside else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    assert c.put("/api/settings", json={"gitlab_token": TOKEN}).status_code == 200
    return c


# --- links -------------------------------------------------------------------------------------


def test_link_shape_per_host() -> None:
    gh, gl, bb = host("github"), host("gitlab"), host("bitbucket")
    assert gh.blob_url("me/shop", SHA, "src/a b.py", 3) == (
        f"https://github.com/me/shop/blob/{SHA}/src/a%20b.py#L3"
    )
    assert gl.blob_url(REPO, SHA, "src/app.py", 3) == (
        f"https://gitlab.com/{REPO}/-/blob/{SHA}/src/app.py#L3"
    )
    assert bb.blob_url("ws/shop", SHA, "src/app.py", 3) == (
        f"https://bitbucket.org/ws/shop/src/{SHA}/src/app.py#lines-3"
    )
    assert (
        gl.blob_url(REPO, SHA, "README.md") == f"https://gitlab.com/{REPO}/-/blob/{SHA}/README.md"
    )
    own = host("gitlab", "https://git.acme.example/gitlab")
    assert own.repo_url(REPO) == f"https://git.acme.example/gitlab/{REPO}"
    assert host(None).key == "github" and host("nope").key == "github"


def test_scanner_links_are_turned_into_the_hosts_shape() -> None:
    blob = f"https://github.com/{REPO}/blob/{SHA}/src/app.py"
    evidence = {
        "file": "src/app.py",
        "link": f"{blob}#L12",
        "links": [f"{blob}#L12", f"{blob}#L40-L44", blob],
        "flows": [{"steps": [{"file": "src/app.py", "line": 12}]}],
        "docs": "https://github.com/other/repo/blob/main/x.py#L1",
        "commit": SHA,
    }
    gl = rehost(evidence, REPO, host("gitlab"))
    base = f"https://gitlab.com/{REPO}/-/blob/{SHA}/src/app.py"
    assert gl["link"] == f"{base}#L12"
    assert gl["links"] == [f"{base}#L12", f"{base}#L40-44", base]
    assert (
        gl["docs"] == evidence["docs"] and gl["commit"] == SHA and gl["flows"] == evidence["flows"]
    )
    bb = rehost(evidence, REPO, host("bitbucket"))
    base = f"https://bitbucket.org/{REPO}/src/{SHA}/src/app.py"
    assert bb["links"] == [f"{base}#lines-12", f"{base}#lines-40:44", base]
    assert rehost(evidence, REPO, host("github")) == evidence


def test_how_a_repo_is_written() -> None:
    gl = host("gitlab")
    assert gl.clean("https://gitlab.com/acme/web/shop.git") == REPO
    assert gl.clean(" acme/shop ") == "acme/shop"
    for bad in ("shop", "acme/../shop", "acme/sh op", "https://evil.example/acme/shop", ""):
        with pytest.raises(RepoHostInvalid):
            gl.clean(bad)
    with pytest.raises(RepoHostInvalid):
        host("bitbucket").clean("ws/group/shop")  # two parts only


# --- the address a person types ------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "http://gitlab.acme.example",  # the token would travel in clear text
        "https://localhost",
        "https://gitlab.internal",
        "https://127.0.0.1",
        "https://10.0.0.5",
        "https://192.168.1.20:8443",
        "https://169.254.169.254",
        "https://[::1]",
        "https://user:pw@gitlab.acme.example",
        "https://gitlab.acme.example/?next=x",
        "ftp://gitlab.acme.example",
        "gitlab.acme.example",
    ],
)
def test_private_and_local_gitlab_addresses_are_refused(address: str) -> None:
    with pytest.raises(RepoHostInvalid):
        clean_gitlab_url(address)


def test_an_address_that_resolves_inside_the_network_is_refused(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _dns(monkeypatch, inside="gitlab.sneaky.example")
    c = _admin()
    r = c.put("/api/settings", json={"gitlab_url": "https://gitlab.sneaky.example"})
    assert r.status_code == 400 and "can't be used" in r.json()["detail"]
    r = c.put("/api/settings", json={"gitlab_url": "https://192.168.1.20"})
    assert r.status_code == 400 and "public addresses" in r.json()["detail"]
    assert c.get("/api/settings").json()["values"]["gitlab_url"] == ""
    r = c.put("/api/settings", json={"gitlab_url": "https://Git.Acme.example/gitlab/"})
    assert r.status_code == 200, r.text


def test_a_saved_private_address_is_refused_again_when_used(db: Session) -> None:
    """The guard runs on every request, so an address that got into the settings some other way
    (or that changed where it points) still reaches nothing inside."""
    c = _admin()
    set_setting(db, "gitlab_url", "https://10.0.0.5")
    db.commit()
    with respx.mock(assert_all_called=False) as router:
        calls = router.route(host="10.0.0.5").mock(return_value=httpx.Response(200, json=[]))
        gitlab = next(h for h in c.get("/api/repos").json() if h["host"] == "gitlab")
        assert gitlab["repos"] == [] and "can't be used" in gitlab["error"]
        r = c.post("/api/integrations/gitlab/test").json()
        assert r["ok"] is False and TOKEN not in str(r)
        assert not calls.called
    # Straight at the HTTP layer, past the settings check: the guarded client refuses it.
    from app.services.gitlab import GitLab

    with respx.mock(assert_all_called=False) as router:
        calls = router.route(host="10.0.0.5").mock(return_value=httpx.Response(200, json=[]))
        with pytest.raises(RepoError, match="doesn't reach that GitLab address"):
            GitLab("https://10.0.0.5", TOKEN).list_repos()
        assert not calls.called


def test_changing_the_address_forgets_the_token(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _dns(monkeypatch)
    c = _admin()
    assert is_set(db, "gitlab_token")
    assert (
        c.put("/api/settings", json={"gitlab_url": "https://git.acme.example"}).status_code == 200
    )
    db.expire_all()
    assert not is_set(db, "gitlab_token")  # never sent to an address it wasn't saved for
    both = {"gitlab_url": "https://git.other.example", "gitlab_token": TOKEN}
    assert c.put("/api/settings", json=both).status_code == 200
    db.expire_all()
    assert is_set(db, "gitlab_token")
    with respx.mock(assert_all_called=False) as router:
        listed = router.get("https://git.other.example/api/v4/projects").mock(
            return_value=httpx.Response(200, json=[_project()])
        )
        gitlab = next(h for h in c.get("/api/repos").json() if h["host"] == "gitlab")
        assert [r["full_name"] for r in gitlab["repos"]] == [REPO]
        assert listed.calls[0].request.headers["private-token"] == TOKEN


# --- the API -------------------------------------------------------------------------------------


def test_listing_projects(db: Session) -> None:
    c = client()
    setup_admin(c)
    hosts = {h["host"]: h for h in c.get("/api/repos").json()}
    assert hosts["gitlab"] == {
        "host": "gitlab",
        "name": "GitLab",
        "connected": False,
        "error": None,
        "repos": [],
    }
    c.put("/api/settings", json={"gitlab_token": TOKEN})
    with respx.mock(assert_all_called=False) as router:
        pages = {
            "1": httpx.Response(
                200,
                json=[_project(), _project("acme/site", visibility="public")],
                headers={"x-next-page": "2"},
            ),
            "2": httpx.Response(
                200, json=[_project("acme/new", default_branch=None, empty_repo=True)]
            ),
        }
        listed = router.get(f"{API}/projects").mock(
            side_effect=lambda request: pages[request.url.params["page"]]
        )
        body = c.get("/api/repos").json()
        gitlab = next(h for h in body if h["host"] == "gitlab")
        assert gitlab["connected"] is True and gitlab["error"] is None
        assert [(r["full_name"], r["private"], r["empty"]) for r in gitlab["repos"]] == [
            (REPO, True, False),
            ("acme/site", False, False),
            ("acme/new", True, True),
        ]
        assert all(r["host"] == "gitlab" for r in gitlab["repos"])
        first = listed.calls[0].request
        assert first.headers["private-token"] == TOKEN
        assert first.url.params["membership"] == "true"
        assert TOKEN not in str(body)
        r = c.post("/api/integrations/gitlab/test").json()
        assert r == {
            "ok": True,
            "checks": [],
            "message": "Works. The token can read 3 repos on gitlab.com.",
        }


def test_a_refused_token_says_so(db: Session) -> None:
    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        listed = router.get(f"{API}/projects")
        listed.mock(return_value=httpx.Response(401, json={"message": "401 Unauthorized"}))
        gitlab = next(h for h in c.get("/api/repos").json() if h["host"] == "gitlab")
        assert gitlab["repos"] == [] and "isn't valid or has expired" in gitlab["error"]
        r = c.post("/api/integrations/gitlab/test").json()
        assert r["ok"] is False and "isn't valid" in r["message"] and TOKEN not in str(r)
        listed.mock(return_value=httpx.Response(403, json={"error": "insufficient_scope"}))
        assert "read_api" in c.post("/api/integrations/gitlab/test").json()["message"]
        listed.mock(return_value=httpx.Response(302, headers={"location": "https://evil.example"}))
        assert "redirect" in c.post("/api/integrations/gitlab/test").json()["message"]
        listed.mock(return_value=httpx.Response(200, json=[]))
        assert "can't read any repo" in c.post("/api/integrations/gitlab/test").json()["message"]
    c.put("/api/settings", json={"gitlab_token": ""})
    r = c.post("/api/integrations/gitlab/test").json()
    assert r["ok"] is False and "Connect GitLab first" in r["message"]


def _linked(c: TestClient, router: respx.Router) -> int:
    router.get(PROJECT).mock(return_value=httpx.Response(200, json=_project()))
    app_id = int(c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    r = c.patch(
        f"/api/apps/{app_id}",
        json={"repo": f"https://gitlab.com/{REPO}", "repo_host": "gitlab"},
    )
    assert r.status_code == 200, r.text
    assert (r.json()["repo"], r.json()["repo_host"]) == (REPO, "gitlab")
    assert r.json()["repo_url"] == f"https://gitlab.com/{REPO}"
    return app_id


def test_linking_a_project_and_what_stays_github_only(db: Session) -> None:
    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        url = f"/api/apps/{app_id}"
        # GitHub issues and pull request reviews go by the app's GitHub repo: it has none.
        r = c.patch(url, json={"github_issues": True})
        assert r.status_code == 422 and "Link a GitHub repo first" in r.json()["detail"]
        assert c.patch(url, json={"pr_review": True}).status_code == 422
        # A project the token can't see, and a host that isn't connected.
        router.get(f"{API}/projects/acme%2Fgone").mock(return_value=httpx.Response(404, json={}))
        r = c.patch(url, json={"repo": "acme/gone", "repo_host": "gitlab"})
        assert r.status_code == 422 and "can't see acme/gone" in r.json()["detail"]
        r = c.patch(url, json={"repo": "ws/shop", "repo_host": "bitbucket"})
        assert r.status_code == 422
        # A repo-only app on GitLab; the same name on GitHub is another app.
        r = c.post("/api/apps", json={"repo": REPO, "repo_host": "gitlab"})
        assert r.status_code in (200, 201), r.text
        assert (r.json()["name"], r.json()["repo_host"], r.json()["url"]) == (
            "shop",
            "gitlab",
            None,
        )
        # Unlinking goes back to no repo.
        r = c.patch(url, json={"repo": ""})
        assert (r.json()["repo"], r.json()["repo_url"], r.json()["repo_host"]) == (
            None,
            None,
            "github",
        )


def test_a_github_push_never_starts_a_gitlab_apps_scan(db: Session) -> None:
    from app.routes.hooks import _start_code_scans

    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
    app = db.get(App, app_id)
    assert app is not None
    app.repo_last_sha = "aaa111"
    db.commit()
    push = {
        "ref": "refs/heads/main",
        "after": "bbb222",
        "repository": {"full_name": REPO, "default_branch": "main"},
    }
    assert _start_code_scans(db, push) == 0


def test_new_commit_triggers_a_code_scan(db: Session) -> None:
    from worker.main import poll_repo_commits

    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        branch = router.get(f"{PROJECT}/repository/branches/main")
        branch.mock(return_value=httpx.Response(200, json={"name": "main", "commit": {"id": SHA}}))
        assert poll_repo_commits(db) == 0  # code never scanned yet: not polled
        app = db.get(App, app_id)
        assert app is not None
        app.repo_last_sha = SHA
        db.commit()
        assert poll_repo_commits(db) == 0  # same commit
        newer = {"name": "main", "commit": {"id": "c" * 40}}
        branch.mock(return_value=httpx.Response(200, json=newer))
        assert poll_repo_commits(db) == 1
        assert c.get("/api/scans", params={"app_id": app_id}).json()[0]["trigger"] == "commit"
        assert poll_repo_commits(db) == 0  # one already queued


# --- the archive ---------------------------------------------------------------------------------


def _ctx(db: Session, app_id: int) -> Any:
    return SimpleNamespace(db=db, app=db.get(App, app_id), job=SimpleNamespace(payload={}))


def _mock_code(router: respx.Router, archive: httpx.Response) -> respx.Route:
    router.get(f"{PROJECT}/repository/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main", "commit": {"id": SHA}})
    )
    return router.get(f"{PROJECT}/repository/archive.zip").mock(return_value=archive)


def test_the_archive_is_unpacked_safely(db: Session, tmp_path: Path) -> None:
    c = _admin()
    zipped = _archive({"src/app.py": "print('hi')\n", "README.md": "# Shop\n"})
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        got = _mock_code(router, httpx.Response(200, content=zipped))
        source = repo_source(_ctx(db, app_id))
        assert isinstance(source, code_archive.ArchiveSource)
        root, ref = source.fetch(tmp_path / "work" / "repo")
        request = got.calls[0].request
    assert ref == SHA and request.url.params["sha"] == SHA
    assert request.headers["private-token"] == TOKEN
    assert (root / "src" / "app.py").read_text() == "print('hi')\n"
    assert not (root / "passwd").exists()  # the symlink was left out, not followed
    assert not (tmp_path / "work" / "archive.zip").exists()  # deleted once unpacked
    result = source.result(ref)
    assert (result["repo"], result["host"], result["branch"], result["commit"]) == (
        REPO,
        "gitlab",
        "main",
        SHA,
    )
    assert result["archive"]["history"] is False and result["archive"]["files"] == 2
    assert sum(result["archive"]["left_out"].values()) == 1
    # File links come out in GitLab's shape.
    from core.findings import Category, FindingIn, Severity

    f = FindingIn(
        check_id="code.pattern.x",
        category=Category.code,
        severity=Severity.medium,
        title="t",
        location=f"{REPO}/src/app.py:1",
        summary="s",
        evidence={"link": f"https://github.com/{REPO}/blob/{SHA}/src/app.py#L1"},
        fix="f",
    )
    assert source.tidy([f])[0].evidence["link"] == (
        f"https://gitlab.com/{REPO}/-/blob/{SHA}/src/app.py#L1"
    )
    app = db.get(App, app_id)
    assert app is not None
    source.saved(_ctx(db, app_id), app, ref)
    assert app.repo_last_sha == SHA


def test_an_oversized_archive_is_refused(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    monkeypatch.setattr(code_archive, "MAX_ARCHIVE_BYTES", 1000)
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        _mock_code(router, httpx.Response(200, content=b"PK" + b"0" * 5000))
        source = repo_source(_ctx(db, app_id))
        with pytest.raises(JobSkipped, match="is over 0 MB as an archive"):
            source.fetch(tmp_path / "work" / "repo")
    assert not (tmp_path / "work" / "archive.zip").exists()
    assert not (tmp_path / "work" / "repo").exists()


def test_a_zip_bomb_or_a_path_that_escapes_is_refused(db: Session, tmp_path: Path) -> None:
    c = _admin()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("shop/../../escape.txt", "x")
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        _mock_code(router, httpx.Response(200, content=buf.getvalue()))
        with pytest.raises(JobSkipped, match="outside its own folder"):
            repo_source(_ctx(db, app_id)).fetch(tmp_path / "work" / "repo")
        _mock_code(router, httpx.Response(200, content=b"<html>Sign in</html>"))
        with pytest.raises(JobSkipped, match="not a zip"):
            repo_source(_ctx(db, app_id)).fetch(tmp_path / "work2" / "repo")
    assert not (tmp_path / "escape.txt").exists()


def test_a_refused_token_ends_the_scan_in_plain_words(db: Session, tmp_path: Path) -> None:
    c = _admin()
    with respx.mock(assert_all_called=False) as router:
        app_id = _linked(c, router)
        archive = _mock_code(router, httpx.Response(401, json={"message": "401 Unauthorized"}))
        source = repo_source(_ctx(db, app_id))
        with pytest.raises(JobSkipped, match="isn't valid or has expired") as err:
            source.fetch(tmp_path / "a" / "repo")
        assert TOKEN not in str(err.value)
        archive.mock(return_value=httpx.Response(403, json={"error": "insufficient_scope"}))
        with pytest.raises(JobSkipped, match="read_repository"):
            source.fetch(tmp_path / "b" / "repo")
        # Before any download: no such branch, an empty project, a token that lost the project.
        router.get(f"{PROJECT}/repository/branches/main").mock(
            return_value=httpx.Response(404, json={})
        )
        with pytest.raises(JobSkipped, match="has no branch main"):
            repo_source(_ctx(db, app_id))
        router.get(PROJECT).mock(return_value=httpx.Response(200, json=_project(empty_repo=True)))
        with pytest.raises(JobSkipped, match="This repo is empty"):
            repo_source(_ctx(db, app_id))
        router.get(PROJECT).mock(return_value=httpx.Response(401, json={}))
        with pytest.raises(JobSkipped, match="isn't valid"):
            repo_source(_ctx(db, app_id))
    assert backend(db, "gitlab").host.name == "GitLab"
