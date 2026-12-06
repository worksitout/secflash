"""Tests for the GitHub issues sync against a mocked GitHub API: it turns on only for a private
repo (and stops when the repo is unlinked), a new finding opens an issue, fixed closes it with a
comment, came back reopens it, ignored closes it as not planned, an issue a person closed stays
closed until the finding comes back, at most 20 new issues per sync, a 403 names the Issues
permission, a repo that turned public pauses with an alert, no secret value reaches GitHub, a
finished report queues the sync, and the links show on issues.

Uses: respx (GitHub mocked), the API client, worker.jobs.github_issues. Used by: pytest.
"""

import json
import re
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Event, Finding, GithubIssue, Job, Scan
from app.services.github import API
from app.services.github_issues import KIND
from app.services.projects import default_project
from app.services.report_rows import all_rows
from app.services.scans import maybe_close_scan
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from worker.jobs.github_issue_text import issue_body, issue_title
from worker.jobs.github_issues import run_github_issues

TOKEN = "github_pat_TESTTOKEN123"
REPO = "me/shop"
BASE = f"{API}/repos/{REPO}"


class FakeGitHub:
    """Just enough of GitHub's issues API: issues by number, their comments and state changes."""

    def __init__(self, router: respx.Router, *, private: bool = True) -> None:
        self.private = private
        self.issues: dict[int, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.create_status = 201
        self.rate_limit_after: int | None = None  # issues opened before the rate limit hits
        router.get(BASE).mock(side_effect=self._repo)
        router.post(f"{BASE}/labels").mock(return_value=httpx.Response(201, json={}))
        router.post(f"{BASE}/issues").mock(side_effect=self._create)
        issue = re.compile(rf"^{re.escape(BASE)}/issues/(?P<n>\d+)$")
        router.route(method="GET", url__regex=issue).mock(side_effect=self._get)
        router.route(method="PATCH", url__regex=issue).mock(side_effect=self._patch)
        router.post(url__regex=rf"^{re.escape(BASE)}/issues/(?P<n>\d+)/comments$").mock(
            side_effect=self._comment
        )

    def _repo(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"full_name": REPO, "private": self.private, "has_issues": True}
        )

    def _create(self, request: httpx.Request) -> httpx.Response:
        if self.rate_limit_after is not None and len(self.issues) >= self.rate_limit_after:
            return httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={})
        if self.create_status != 201:
            return httpx.Response(
                self.create_status,
                json={"message": "Resource not accessible by personal access token"},
            )
        n = len(self.issues) + 1
        body = json.loads(request.content)
        self.issues[n] = {**body, "state": "open", "comments": [], "reasons": []}
        self.calls.append(("create", str(n)))
        return httpx.Response(
            201, json={"number": n, "html_url": f"https://github.com/{REPO}/issues/{n}"}
        )

    def _get(self, request: httpx.Request, n: str) -> httpx.Response:
        it = self.issues.get(int(n))
        if it is None:
            return httpx.Response(404, json={})
        return httpx.Response(200, json={"number": int(n), "state": it["state"]})

    def _patch(self, request: httpx.Request, n: str) -> httpx.Response:
        body = json.loads(request.content)
        it = self.issues[int(n)]
        it["state"] = body["state"]
        it["reasons"].append(body.get("state_reason"))
        self.calls.append(("patch", f"{n}:{body['state']}:{body.get('state_reason')}"))
        return httpx.Response(200, json={"number": int(n), "state": it["state"]})

    def _comment(self, request: httpx.Request, n: str) -> httpx.Response:
        self.issues[int(n)]["comments"].append(json.loads(request.content)["body"])
        self.calls.append(("comment", n))
        return httpx.Response(201, json={})


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeGitHub(router)


def _app(db: Session, **kw: Any) -> App:
    set_setting(db, "github_token", TOKEN)
    app = App(
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        project_id=default_project(db).id,
        repo=REPO,
        github_issues=True,
        **kw,
    )
    db.add(app)
    db.commit()
    return app


def _finding(db: Session, app: App, n: int = 1, **kw: Any) -> Finding:
    fields: dict[str, Any] = {
        "source": "headers",
        "check_id": "headers.csp_missing",
        "category": "security",
        "severity": "critical",
        "title": f"Content-Security-Policy header is missing {n}",
        "location": f"https://shop.example/page{n}",
        "summary": "Without it, injected scripts run freely.",
        "evidence": {"header": "missing"},
        "fix": "Add a Content-Security-Policy header.",
        "status": "open",
    }
    fields.update(kw)
    f = Finding(app_id=app.id, fingerprint=f"fp-{app.id}-{n}", **fields)
    db.add(f)
    db.commit()
    return f


def _sync(db: Session, app: App) -> None:
    run_github_issues(db, {"app_id": app.id})
    db.expire_all()


def _mapping(db: Session, f: Finding) -> GithubIssue:
    m = db.scalar(select(GithubIssue).where(GithubIssue.finding_id == f.id))
    assert m is not None
    return m


def test_new_fixed_came_back_and_ignored(db: Session, gh: FakeGitHub) -> None:
    app = _app(db)
    f = _finding(db, app)
    _finding(db, app, 2, severity="medium")  # below the default floor (critical only)
    _sync(db, app)
    assert list(gh.issues) == [1]
    issue = gh.issues[1]
    assert issue["title"] == "[SF-SEC-103] Content-Security-Policy header is missing 1 on Shop"
    assert issue["labels"] == ["secflash"]
    assert "Why it matters" in issue["body"] and "How to fix" in issue["body"]
    # SECFLASH_BASE_URL is localhost in tests: no link a GitHub reader couldn't open.
    assert "localhost" not in issue["body"] and "Open the issue in SecFlash" not in issue["body"]
    m = _mapping(db, f)
    assert (m.number, m.state, m.url) == (1, "open", f"https://github.com/{REPO}/issues/1")
    ev = db.scalar(select(Event).where(Event.kind == "github_issues_synced"))
    assert ev is not None and ev.message == "Opened 1 GitHub issue for Shop"

    # A second sync with nothing new does nothing.
    _sync(db, app)
    assert gh.calls == [("create", "1")]

    # Marked fixed by a person: waits for a report to confirm it.
    f.status, f.manual_fixed, f.fixed_at = "fixed", True, utcnow()
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "open"

    # Fixed by a report: a comment, then closed as completed.
    f.manual_fixed = False
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "closed" and gh.issues[1]["reasons"] == ["completed"]
    assert gh.issues[1]["comments"][-1].startswith(
        f"Fixed in SecFlash scan {f.fixed_at.date().isoformat()}"
    )
    assert _mapping(db, f).closed_reason == "fixed"

    # Came back: reopened with a comment.
    f.status, f.fixed_at = "open", None
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "open" and gh.issues[1]["reasons"][-1] == "reopened"
    assert "Seen again in SecFlash" in gh.issues[1]["comments"][-1]

    # Ignored in SecFlash: closed as not planned.
    f.status, f.ignored_reason = "ignored", "accepted risk"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "closed" and gh.issues[1]["reasons"][-1] == "not_planned"
    assert "accepted risk" not in gh.issues[1]["comments"][-1]
    last = db.get(App, app.id)
    assert last is not None and last.github_issues_last is not None
    assert last.github_issues_last["closed"] == 1 and last.github_issues_last["error"] is None


def test_issue_a_person_closed_stays_closed(db: Session, gh: FakeGitHub) -> None:
    app = _app(db)
    f = _finding(db, app)
    _sync(db, app)
    gh.issues[1]["state"] = "closed"  # someone closed it on GitHub; the finding is still open
    _sync(db, app)
    f.status, f.ignored_reason = "ignored", "later"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["comments"] == [] and gh.issues[1]["reasons"] == []
    assert _mapping(db, f).closed_reason == "person"
    # Reopened in SecFlash: the person's close still stands.
    f.status = "open"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "closed"
    # Fixed, then seen again by a report: now it reopens.
    f.status, f.fixed_at = "fixed", utcnow()
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["comments"] == []  # already closed: nothing to say
    f.status = "open"
    db.commit()
    _sync(db, app)
    assert gh.issues[1]["state"] == "open"


def test_at_most_20_new_issues_per_sync(db: Session, gh: FakeGitHub) -> None:
    app = _app(db, github_issues_min_severity="medium")
    for n in range(25):
        _finding(db, app, n, severity="medium" if n % 2 else "critical")
    _sync(db, app)
    assert len(gh.issues) == 20
    # Worst first: all 13 criticals got an issue before the mediums.
    crit = db.scalars(select(Finding.id).where(Finding.severity == "critical")).all()
    mapped = set(db.scalars(select(GithubIssue.finding_id)))
    assert set(crit) <= mapped
    ev = db.scalar(select(Event).where(Event.kind == "github_issues_synced"))
    assert ev is not None
    assert ev.message == "Opened 20 GitHub issues for Shop; 5 more wait for the next sync"
    assert ev.data["waiting"] == 5
    _sync(db, app)
    assert len(gh.issues) == 25


def test_403_names_the_issues_permission(db: Session, gh: FakeGitHub) -> None:
    app = _app(db)
    _finding(db, app)
    gh.create_status = 403
    _sync(db, app)
    fresh = db.get(App, app.id)
    assert fresh is not None and fresh.github_issues_last is not None
    error = fresh.github_issues_last["error"]
    assert "Issues to Read and write" in error
    assert TOKEN not in error
    ev = db.scalar(select(Event).where(Event.kind == "github_issues_failed"))
    assert ev is not None and "Issues to Read and write" in ev.message
    assert db.scalar(select(GithubIssue)) is None


def test_rate_limit_stops_and_keeps_what_was_opened(db: Session, gh: FakeGitHub) -> None:
    app = _app(db)
    for n in range(3):
        _finding(db, app, n)
    gh.rate_limit_after = 1
    _sync(db, app)
    assert len(db.scalars(select(GithubIssue)).all()) == 1  # the one opened is kept
    fresh = db.get(App, app.id)
    assert fresh is not None and fresh.github_issues_last is not None
    assert "rate limit" in fresh.github_issues_last["error"]
    assert fresh.github_issues_last["waiting"] == 2


def test_public_repo_pauses_with_an_alert(db: Session, gh: FakeGitHub) -> None:
    app = _app(db)
    _finding(db, app)
    gh.private = False
    _sync(db, app)
    _sync(db, app)
    assert gh.issues == {}
    fresh = db.get(App, app.id)
    assert fresh is not None and "public" in fresh.github_issues_paused
    alerts = db.scalars(select(Alert).where(Alert.kind == "github_sync_paused")).all()
    assert len(alerts) == 1  # once, not on every sync
    # Private again: it resumes by itself.
    gh.private = True
    _sync(db, app)
    fresh = db.get(App, app.id)
    assert fresh is not None and fresh.github_issues_paused == ""
    assert len(gh.issues) == 1


def test_no_secret_value_or_evidence_in_the_issue(db: Session) -> None:
    app = _app(db)
    masked = "sk_l…9xQz"
    f = _finding(
        db,
        app,
        source="js_checks",
        check_id="keys.stripe-access-token",
        title="Secret key in public JS: Stripe Access Token",
        location=f"https://shop.example/app.js#stripe-access-token:{masked}",
        summary="Anyone who opens the app can read this key. Contact admin@shop.example.",
        evidence={"file": "https://shop.example/app.js", "line": 3, "key": masked},
        fix="Revoke the key now, issue a new one, and keep it on the server only.",
    )
    title, body = issue_title(f, app), issue_body(f, app)
    for text in (title, body):
        assert masked not in text and "sk_l" not in text
        assert "admin@shop.example" not in text and '"line"' not in text
    assert "Stripe Access Token" in title
    assert "`https://shop.example/app.js`" in body  # where, without the key
    # Text from a scanned site can't mention anyone or inject a link.
    g = _finding(
        db, app, 2, title="Hi @octocat [click](https://evil.example)", summary="see ![x](y)"
    )
    body = issue_body(g, app)
    assert "@octocat" not in body and "[click](https://evil.example)" not in body
    assert r"\[click\]" in body  # shown as text, not a link
    assert "![x](y)" not in body


def test_turn_on_only_for_a_private_repo(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": TOKEN})
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    with respx.mock(assert_all_called=False) as router:
        repo = router.get(BASE)
        r = c.patch(f"/api/apps/{app['id']}", json={"github_issues": True})
        assert r.status_code == 422 and "Link a GitHub repo first" in r.json()["detail"]
        repo.mock(
            return_value=httpx.Response(
                200, json={"full_name": REPO, "default_branch": "main", "private": False}
            )
        )
        assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
        r = c.patch(f"/api/apps/{app['id']}", json={"github_issues": True})
        assert r.status_code == 422
        assert "is public" in r.json()["detail"] and "security advisories" in r.json()["detail"]
        repo.mock(
            return_value=httpx.Response(
                200, json={"full_name": REPO, "default_branch": "main", "private": True}
            )
        )
        r = c.patch(
            f"/api/apps/{app['id']}",
            json={"github_issues": True, "github_issues_min_severity": "medium"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["github_issues"] is True
        assert r.json()["github_issues_min_severity"] == "medium"
        bad = c.patch(f"/api/apps/{app['id']}", json={"github_issues_min_severity": "info"})
        assert bad.status_code == 422
    # Unlinking the repo stops the sync.
    r = c.patch(f"/api/apps/{app['id']}", json={"repo": ""})
    assert r.json()["github_issues"] is False


def test_finished_report_queues_the_sync_and_issues_show_the_link(
    db: Session, gh: FakeGitHub
) -> None:
    app = _app(db)
    f = _finding(db, app)
    scan = Scan(
        app_id=app.id,
        kind="headers",
        trigger="manual",
        status="running",
        started_at=utcnow() - timedelta(minutes=1),
    )
    db.add(scan)
    db.flush()
    db.add(Job(kind="headers", payload={"app_id": app.id}, scan_id=scan.id, status="done"))
    db.flush()
    maybe_close_scan(db, scan)
    db.commit()
    jobs = db.scalars(select(Job).where(Job.kind == KIND)).all()
    assert [j.payload for j in jobs] == [{"app_id": app.id, "scan_id": scan.id}]
    assert jobs[0].scan_id is None  # not part of the scan: a failed sync never fails it
    run_github_issues(db, jobs[0].payload)

    c = client()
    setup_admin(c)
    one = c.get(f"/api/issues/{f.id}").json()
    assert one["github_issue"] == {"number": 1, "url": f"https://github.com/{REPO}/issues/1"}
    listed = c.get("/api/issues").json()["items"]
    assert listed[0]["github_issue"]["number"] == 1
    report = c.get(f"/api/reports/{scan.id}").json()
    rows = [r for r in all_rows(report) if r["id"] == f.id]
    assert rows and rows[0]["github_issue"]["number"] == 1
