"""The issues sync (job kind github_issues, queued when a report of an app with the sync on
finishes). One loop, one way, from SecFlash to the app's tracker: GitHub here, Linear, Jira, Plane
and Asana in worker.jobs.trackers. A new open finding at or above the app's lowest severity gets an
issue (at most 20 per sync; the rest wait for the next one), a fixed finding gets a comment and is
closed, one that came back is reopened with a comment, an ignored one is closed as not planned. An
issue a person closed in the tracker stays closed unless the finding comes back. On GitHub the
repo's visibility is checked first every time: a repo that turned public pauses the sync and raises
an alert. Errors (a 403 naming the missing Issues permission, rate limits) are recorded on the app
and in Logs, never raised, so a failed sync never fails the report; what was done before an error is
kept (committed per issue), so nothing is opened twice.

Uses: app.services (github, github_issues, alerts, alert_texts, events, plain_errors), app.models,
worker.jobs.github_issue_text, worker.jobs.trackers, httpx. Used by: worker.main.
"""

import logging
from typing import Any

import httpx
from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, GithubIssue, Scan
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.events import log_event
from app.services.github import GitHubError, client, token
from app.services.github_issues import (
    GITHUB,
    SEVERITIES,
    issues_repo,
    public_repo_text,
    sync_on,
    tracker_name,
)
from app.services.plain_errors import plain_error
from worker.jobs import github_issue_text as text
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers.base import Created, Stuck, Tracker, TrackerError
from worker.jobs.trackers.connect import open_tracker

log = logging.getLogger("secflash.github_issues")
MAX_NEW = 20  # new issues per sync
MAX_UPDATES = 50  # closes and reopens per sync
LABEL = "secflash"
PAUSED_KIND = "github_sync_paused"
_SEV_RANK = case({"critical": 0, "medium": 1, "info": 2}, value=Finding.severity, else_=9)


class RateLimited(GitHubError):
    """GitHub asked us to slow down: stop this sync, the rest waits for the next one."""


def _plain(status: int) -> str:
    return plain_error(f"HTTP {status} from api.github.com").text


def rate_limited(r: httpx.Response) -> bool:
    if r.status_code == 429:
        return True
    if r.status_code != 403:
        return False
    if r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers:
        return True
    try:
        data = r.json()
    except ValueError:
        data = {}
    message = str(data.get("message", "")) if isinstance(data, dict) else ""
    return "rate limit" in message.lower()


class Repo:
    """The few issue calls the sync makes on one repo, with plain errors."""

    tracker = GITHUB
    name = "GitHub"

    def __init__(self, c: httpx.Client, repo: str) -> None:
        self.c = c
        self.repo = repo
        self.scope = repo

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
        try:
            r = self.c.request(method, f"/repos/{self.repo}{path}", json=body)
        except httpx.HTTPError as exc:
            raise GitHubError(f"Could not reach GitHub ({http_error_text(exc)}).") from exc
        if rate_limited(r):
            raise RateLimited(_plain(429))
        if r.status_code in (401, 403):
            raise GitHubError(_plain(r.status_code))
        if r.status_code >= 500:
            raise GitHubError(_plain(r.status_code))
        return r

    def info(self) -> dict[str, Any]:
        r = self.call("GET", "")
        if r.status_code == 404:
            raise GitHubError(
                f"The token can't see {self.repo}. Add it to the token's repository access on "
                "GitHub."
            )
        if r.status_code != 200:
            raise GitHubError(f"GitHub answered {r.status_code} for {self.repo}.")
        data = r.json()
        return {
            "full_name": str(data.get("full_name") or self.repo),
            "private": bool(data.get("private")),
            "has_issues": bool(data.get("has_issues", True)),
        }

    def ensure_label(self) -> None:
        """Create the secflash label; any answer but a rate limit is fine (it may exist)."""
        try:
            self.call(
                "POST",
                "/labels",
                {"name": LABEL, "color": "5a6b7b", "description": "Opened by SecFlash"},
            )
        except RateLimited:
            raise
        except GitHubError:
            pass

    def before_create(self) -> None:
        self.ensure_label()

    def create(self, title: str, finding: Finding, app: App, base: str) -> Created:
        number, url = self.open_issue(title, text.issue_body(finding, app, base), True)
        return Created(number=number, url=url)

    def open_issue(self, title: str, body: str, labels: bool) -> tuple[int, str]:
        payload: dict[str, Any] = {"title": title, "body": body}
        if labels:
            payload["labels"] = [LABEL]
        r = self.call("POST", "/issues", payload)
        if r.status_code == 422 and labels:
            return self.open_issue(title, body, labels=False)  # the label was refused: without it
        if r.status_code in (404, 410):
            raise GitHubError(_plain(r.status_code))
        if r.status_code != 201:
            raise GitHubError(f"GitHub answered {r.status_code} when opening an issue.")
        data = r.json()
        return int(data["number"]), str(data["html_url"])[:512]

    def state(self, m: GithubIssue) -> str | None:
        """ "open" or "closed", or None when the issue is gone (deleted or moved)."""
        r = self.call("GET", f"/issues/{m.number}")
        if r.status_code in (301, 404, 410):
            return None
        if r.status_code != 200:
            raise GitHubError(f"GitHub answered {r.status_code} for issue #{m.number}.")
        return str(r.json().get("state") or "open")

    def comment(self, number: int, body: str) -> None:
        r = self.call("POST", f"/issues/{number}/comments", {"body": body})
        if r.status_code != 201:
            raise GitHubError(f"GitHub answered {r.status_code} when commenting on #{number}.")

    def set_state(self, number: int, state: str, reason: str) -> None:
        r = self.call("PATCH", f"/issues/{number}", {"state": state, "state_reason": reason})
        if r.status_code != 200:
            raise GitHubError(f"GitHub answered {r.status_code} for issue #{number}.")

    def close_issue(self, m: GithubIssue, comment: str, why: str) -> None:
        self.comment(m.number, comment)
        self.set_state(m.number, "closed", "not_planned" if why == "ignored" else "completed")

    def reopen_issue(self, m: GithubIssue, comment: str) -> None:
        self.set_state(m.number, "open", "reopened")
        self.comment(m.number, comment)


class Counts:
    def __init__(self) -> None:
        self.opened = self.closed = self.reopened = self.waiting = 0
        self.stuck: str | None = None  # why an issue couldn't move, while the rest went on


def _action(f: Finding, m: GithubIssue) -> str | None:
    """What a mapped issue needs now: close_fixed, close_ignored, reopen, note_fixed (closed
    already; only remember it was fixed), or nothing."""
    if f.status == "open":
        # Closed by SecFlash (or found closed when it was fixed): the finding is back. One a person
        # closed while the finding was open (or ignored) stays closed.
        if m.state == "closed" and m.closed_reason in ("fixed", "ignored"):
            return "reopen"
        return None
    fixed = f.status == "fixed" and not f.manual_fixed  # marked fixed by a person: wait for a scan
    if m.state != "open":
        # Already closed (by a person) and now fixed: if it comes back, it reopens.
        return "note_fixed" if fixed and m.closed_reason != "fixed" else None
    if fixed:
        return "close_fixed"
    if f.status in ("ignored", "expected"):
        return "close_ignored"
    return None


def _update(db: Session, gh: Tracker, f: Finding, m: GithubIssue, action: str, n: Counts) -> None:
    now_state = None if action == "note_fixed" else gh.state(m)
    if action == "note_fixed":
        m.closed_reason = "fixed"  # nothing to do on GitHub
    elif now_state is None:
        m.state = "gone"
    elif action == "reopen":
        if now_state == "closed":
            gh.reopen_issue(m, text.reopened_comment(f, m.closed_reason))
            n.reopened += 1
        m.state, m.closed_reason = "open", ""
    elif action == "close_fixed":
        if now_state == "open":
            gh.close_issue(m, text.fixed_comment(f), "fixed")
            n.closed += 1
        # Fixed either way: if it comes back, it reopens (even one a person closed first).
        m.state, m.closed_reason = "closed", "fixed"
    else:  # close_ignored
        if now_state == "open":
            gh.close_issue(m, text.ignored_comment(f.status), "ignored")
            n.closed += 1
            m.closed_reason = "ignored"
        else:
            m.closed_reason = "person"
        m.state = "closed"
    m.synced_at = utcnow()
    db.commit()


def _sync(db: Session, app: App, gh: Tracker, n: Counts) -> None:
    scope = gh.scope
    mapped = list(db.scalars(select(GithubIssue).where(GithubIssue.app_id == app.id)))
    mapped = [m for m in mapped if m.tracker == gh.tracker and m.repo == scope]
    findings = {
        f.id: f
        for f in db.scalars(select(Finding).where(Finding.id.in_([m.finding_id for m in mapped])))
    }
    todo = [
        (m, f, a)
        for m in mapped
        if m.state != "gone" and (f := findings.get(m.finding_id)) is not None
        if (a := _action(f, m)) is not None
    ]
    n.waiting += max(0, len(todo) - MAX_UPDATES)
    for i, (m, f, a) in enumerate(todo[:MAX_UPDATES]):
        try:
            _update(db, gh, f, m, a, n)
        except Stuck as exc:
            db.rollback()
            n.waiting += 1
            n.stuck = str(exc)
        except TrackerError:
            n.waiting += min(len(todo), MAX_UPDATES) - i
            raise

    have = {m.finding_id for m in mapped}
    new = [
        f
        for f in db.scalars(
            select(Finding)
            .where(
                Finding.app_id == app.id,
                Finding.status == "open",
                Finding.severity.in_(SEVERITIES.get(app.github_issues_min_severity, ("critical",))),
                Finding.source != "uptime",  # Monitoring has its own alerts
            )
            .order_by(_SEV_RANK, Finding.first_seen, Finding.id)
        )
        if f.id not in have
    ]
    n.waiting += max(0, len(new) - MAX_NEW)
    if not new:
        return
    gh.before_create()
    base = text.public_base()
    for i, f in enumerate(new[:MAX_NEW]):
        try:
            made = gh.create(text.issue_title(f, app), f, app, base)
        except TrackerError:
            n.waiting += min(len(new), MAX_NEW) - i
            raise
        db.add(
            GithubIssue(
                app_id=app.id,
                finding_id=f.id,
                tracker=gh.tracker,
                repo=scope,
                number=made.number,
                url=made.url,
                ref=made.ref,
                key=made.key,
            )
        )
        n.opened += 1
        db.commit()  # one row per issue as it is opened, so a later error never opens it twice


def _pause(db: Session, app: App, repo: str) -> None:
    """The repo turned public: stop syncing (once: one alert and one log line)."""
    if app.github_issues_paused:
        return
    app.github_issues_paused = public_repo_text(repo)
    log_event(
        db,
        "github_issues_paused",
        f"GitHub issues paused for {app.name}: {repo} is public now",
        app_id=app.id,
    )
    if PAUSED_KIND in enabled_kinds(db):
        title, message = render(db, PAUSED_KIND, "issues", app=app.name, repo=repo)
        create_alert(db, PAUSED_KIND, title, message, app=app, severity="medium")


def _run_github(db: Session, app: App, n: Counts) -> bool:
    """One sync on GitHub, after checking the repo. True when it paused (the repo turned public)."""
    repo = issues_repo(app) or ""
    with client(token(db)) as c:
        gh = Repo(c, repo)
        info = gh.info()
        if not info["private"]:
            _pause(db, app, info["full_name"])
            return True
        if not info["has_issues"]:
            raise GitHubError(
                f"Issues are turned off for {repo}. Turn them on in the repo's settings."
            )
        if app.github_issues_paused:
            app.github_issues_paused = ""
            log_event(
                db,
                "github_issues_resumed",
                f"GitHub issues resumed for {app.name}: {repo} is private again",
                app_id=app.id,
            )
        _sync(db, app, gh, n)
    return False


def run_github_issues(db: Session, payload: dict[str, Any]) -> None:
    app = db.get(App, int(payload.get("app_id") or 0))
    if app is None or not sync_on(app):
        return  # deleted, turned off or unlinked since it was queued
    scan_id = payload.get("scan_id")
    scan = db.get(Scan, scan_id) if isinstance(scan_id, int) else None
    n = Counts()
    error: str | None = None
    paused = False
    name = tracker_name(app.issue_tracker)
    scope = issues_repo(app)
    try:
        if app.issue_tracker == GITHUB:
            paused = _run_github(db, app, n)
        else:
            with open_tracker(db, app.issue_tracker) as t:
                t.prepare()
                scope = t.scope
                _sync(db, app, t, n)
    except TrackerError as exc:
        db.rollback()  # only the step that failed: every issue done before it was committed
        error = str(exc)
    error = error or n.stuck
    app.github_issues_last = {
        "at": utcnow().isoformat(),
        "scan_id": scan.id if scan else None,
        "opened": n.opened,
        "closed": n.closed,
        "reopened": n.reopened,
        "waiting": n.waiting,
        "error": error,
        "paused": paused,
    }
    data = {
        "opened": n.opened,
        "closed": n.closed,
        "reopened": n.reopened,
        "waiting": n.waiting,
        "repo": scope,
    }
    if n.opened or n.closed or n.reopened or n.waiting:
        log_event(
            db,
            "github_issues_synced",
            text.log_text(app, n.opened, n.closed, n.reopened, n.waiting, name),
            app_id=app.id,
            data=data,
        )
    if n.waiting:
        log.info("%s issues for app %s: %s wait for the next sync", name, app.id, n.waiting)
    if error:
        log_event(
            db,
            "github_issues_failed",
            f"{name} issues for {app.name} stopped: {error}",
            app_id=app.id,
            data={**data, "error": error},
        )
        log.warning("%s issues sync for app %s stopped: %s", name, app.id, error)
    db.commit()
