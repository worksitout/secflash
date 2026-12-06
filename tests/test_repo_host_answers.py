"""A 200 answer that isn't the repo host's (a catch-all page, JSON of another shape: a saved
GitLab address that is not a GitLab) is a RepoError in plain words at every call, so the repo
picker still lists the other hosts, the Test button says what is wrong, a code scan is skipped
with a reason, and the commit poll goes on to the next app.

Uses: respx (GitLab and Bitbucket mocked), app.services (gitlab, bitbucket, repo_http), the API
client, worker.main (the commit poll), tests.test_gitlab and tests.test_bitbucket (their fakes).
Used by: pytest.
"""

import socket
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App
from app.services import repo_http
from app.services.bitbucket import Bitbucket
from app.services.gitlab import GitLab
from core.repo_hosts import RepoError
from tests import test_bitbucket as bb
from tests import test_gitlab as gl
from tests.helpers import client, setup_admin

PAGE = httpx.Response(200, html="<html><body>Welcome</body></html>")
WRONG = "didn't answer like"


@pytest.fixture
def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """The hosts' names resolve to a public address without asking a resolver."""

    def resolve(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def test_read_turns_another_shape_into_a_plain_error() -> None:
    ok = httpx.Response(200, json={"commit": {"id": "abc"}})
    assert repo_http.read(ok, "GitLab", lambda doc: doc["commit"]["id"]) == "abc"
    answers = [PAGE, httpx.Response(200, json=[]), httpx.Response(200, json={"commit": None})]
    for r in [*answers, httpx.Response(200, json={"commit": "x"}), httpx.Response(200, json=7)]:
        with pytest.raises(RepoError, match="That address didn't answer like GitLab"):
            repo_http.read(r, "GitLab", lambda doc: doc["commit"]["id"])


OTHER_SHAPES = [
    PAGE,
    httpx.Response(200, json={"ok": True}),
    httpx.Response(200, json=["a", "b"]),
    httpx.Response(200, json=[{"name": "no path here"}]),
    httpx.Response(200, json={"values": [{"slug": "no full name"}]}),
    httpx.Response(200, json={"values": "many"}),
]


@pytest.mark.usefixtures("_public_dns")
@pytest.mark.parametrize("answer", OTHER_SHAPES[:4])
def test_gitlab_calls_say_the_address_is_not_a_gitlab(answer: httpx.Response) -> None:
    host = GitLab("https://gitlab.com", gl.TOKEN)
    calls: list[Callable[[], Any]] = [
        host.user,
        host.list_repos,
        lambda: host.check_repo(gl.REPO),
        lambda: host.branch_sha(gl.REPO, "main"),
    ]
    with respx.mock(assert_all_called=False) as router:
        router.route(host="gitlab.com").mock(return_value=answer)
        for call in calls:
            if call == host.user and answer.content.startswith(b"{"):
                continue  # any JSON object is read as "a user with no name"
            with pytest.raises(RepoError, match=WRONG) as err:
                call()
            assert gl.TOKEN not in str(err.value)


@pytest.mark.usefixtures("_public_dns")
@pytest.mark.parametrize("answer", [OTHER_SHAPES[i] for i in (0, 2, 4, 5)])
def test_bitbucket_calls_say_so_too(answer: httpx.Response) -> None:
    host = Bitbucket(bb.EMAIL, bb.TOKEN, "acme")
    calls: list[Callable[[], Any]] = [
        host.list_repos,
        lambda: host.check_repo(bb.REPO),
        lambda: host.branch_sha(bb.REPO, "main"),
    ]
    with respx.mock(assert_all_called=False) as router:
        router.route(host="api.bitbucket.org").mock(return_value=answer)
        for call in calls:
            with pytest.raises(RepoError, match=WRONG) as err:
                call()
            assert bb.TOKEN not in str(err.value)


def _both_connected() -> Any:
    c = client()
    setup_admin(c)
    saved = {
        "gitlab_token": gl.TOKEN,
        "bitbucket_token": bb.TOKEN,
        "bitbucket_email": bb.EMAIL,
        "bitbucket_workspace": "acme",
    }
    assert c.put("/api/settings", json=saved).status_code == 200
    return c


def test_one_host_answering_wrong_hides_no_other_host(db: Session) -> None:
    c = _both_connected()
    with respx.mock(assert_all_called=False) as router:
        router.route(host="gitlab.com").mock(return_value=PAGE)
        router.get(f"{bb.API}/repositories/acme").mock(
            return_value=httpx.Response(200, json={"values": [bb._repo()]})
        )
        r = c.get("/api/repos")
        assert r.status_code == 200, r.text
        hosts = {h["host"]: h for h in r.json()}
        assert WRONG in hosts["gitlab"]["error"] and hosts["gitlab"]["repos"] == []
        assert [x["full_name"] for x in hosts["bitbucket"]["repos"]] == [bb.REPO]
        assert hosts["bitbucket"]["error"] is None
        tested = c.post("/api/integrations/gitlab/test")
        assert tested.status_code == 200, tested.text
        assert tested.json()["ok"] is False and WRONG in tested.json()["message"]
        assert gl.TOKEN not in r.text + tested.text


def test_the_commit_poll_goes_on_after_a_host_that_answers_wrong(db: Session) -> None:
    from worker.main import poll_repo_commits

    c = _both_connected()
    with respx.mock(assert_all_called=False) as router:
        router.get(gl.PROJECT).mock(return_value=httpx.Response(200, json=gl._project()))
        router.get(bb.REPO_URL).mock(return_value=httpx.Response(200, json=bb._repo()))
        ids = {}
        linked = (("gitlab", "gitlab.com", gl.REPO), ("bitbucket", "bitbucket.org", bb.REPO))
        for key, site, repo in linked:
            made = c.post("/api/apps", json={"url": f"https://{key}.example"}).json()
            body = {"repo": f"https://{site}/{repo}", "repo_host": key}
            assert c.patch(f"/api/apps/{made['id']}", json=body).status_code == 200
            ids[key] = int(made["id"])
        for app_id in ids.values():
            app = db.get(App, app_id)
            assert app is not None
            app.repo_last_sha, app.repo_branch = "a" * 40, "main"
        db.commit()
        # GitLab's address now answers every call with a page; Bitbucket has a new commit.
        router.route(host="gitlab.com").mock(return_value=PAGE)
        newer = {"name": "main", "target": {"hash": "c" * 40}}
        router.get(f"{bb.REPO_URL}/refs/branches/main").mock(
            return_value=httpx.Response(200, json=newer)
        )
        assert poll_repo_commits(db) == 1
        scans = c.get("/api/scans", params={"app_id": ids["bitbucket"]}).json()
        assert scans[0]["trigger"] == "commit"
        assert c.get("/api/scans", params={"app_id": ids["gitlab"]}).json() == []
