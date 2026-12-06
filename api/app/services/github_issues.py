"""Issues for findings, the per-app opt-in (App settings, admins only). An app picks one tracker:
GitHub, Linear, Jira, Plane or Asana. On GitHub the issues go to the app's linked repo, or to
another repo picked for them (apps.issues_repo: an app with no GitHub repo of its own, or one
private repo for every app's issues). Turning it on (GitHub only for a private repo: issues on a
public repo are public and would show the app's weak spots to anyone; the others once connected,
with no call to them here), queueing the sync after a report or when a person ignores or reopens an
issue that has one (the worker does the calls, worker.jobs.github_issues) and the "GitHub #123" and
"Linear ENG-12" links the dashboard and MCP show on issues. The GitHub-named columns and the
github_issues on/off field hold the setting for whichever tracker the app picked.

Uses: app.models (App, Finding, GithubIssue, Job, Scan), app.services (github, events, settings),
worker.jobs.trackers.base, worker.queue.
Used by: app.routes.issues, app.services (app_update, scans, reports, issue_status),
app.mcptools (apps, issues), worker.jobs.github_issues.
"""

from collections.abc import Iterable
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models import App, Finding, GithubIssue, Job, Scan
from app.services.events import log_event
from app.services.github import GitHubError, check_repo, token
from app.services.repo_hosts import github_repo
from app.services.settings import is_set
from worker.jobs.trackers.base import TrackerError
from worker.queue import enqueue

KIND = "github_issues"
GITHUB = "github"
TRACKER_NAMES = {
    GITHUB: "GitHub",
    "linear": "Linear",
    "jira": "Jira",
    "plane": "Plane",
    "asana": "Asana",
}
# What each tracker needs saved in Integrations before an app can turn it on.
TRACKER_SETTINGS: dict[str, tuple[str, ...]] = {
    "linear": ("linear_api_key", "linear_team_id"),
    "jira": ("jira_api_token", "jira_site", "jira_email", "jira_project_key"),
    "plane": ("plane_api_key", "plane_workspace", "plane_project"),
    "asana": ("asana_token", "asana_project_id"),
}
# Lowest severity that gets an issue → the severities that do.
SEVERITIES: dict[str, tuple[str, ...]] = {
    "critical": ("critical",),
    "medium": ("critical", "medium"),
}
ADVISORIES = (
    "Use GitHub's private security advisories for it instead (the repo's Security tab → "
    "Advisories), or make the repo private."
)


def public_repo_text(repo: str) -> str:
    return (
        f"{repo} is public. GitHub issues on a public repo are public too, so they would show "
        f"this app's weak spots to anyone. {ADVISORIES}"
    )


def tracker_name(tracker: str) -> str:
    return TRACKER_NAMES.get(tracker, tracker)


def issues_repo(app: App) -> str | None:
    """The GitHub repo this app's issues are opened in: the one picked for them, else the
    app's linked repo when that is on GitHub."""
    return app.issues_repo or github_repo(app)


def sync_on(app: App) -> bool:
    """Whether the app's sync runs: turned on, and on GitHub with a repo to open issues in."""
    return app.github_issues and (app.issue_tracker != GITHUB or bool(issues_repo(app)))


def check_can_turn_on(db: Session, repo: str | None, tracker: str = GITHUB) -> None:
    """Refuse (TrackerError, a plain sentence) unless the tracker is connected; on GitHub, unless
    the app's repo is linked, readable and private, with Issues turned on."""
    if tracker != GITHUB:
        if not all(is_set(db, key) for key in TRACKER_SETTINGS[tracker]):
            name = tracker_name(tracker)
            raise TrackerError(f"Connect {name} first: Integrations → {name}.")
        return
    if not repo:
        raise GitHubError(
            "Link a GitHub repo first (App settings → GitHub repo), or pick the repo the issues "
            "go to."
        )
    found = check_repo(token(db), repo)
    if not found["private"]:
        raise GitHubError(public_repo_text(found["full_name"]))
    if not found["has_issues"]:
        raise GitHubError(f"Issues are turned off for {repo}. Turn them on in the repo's settings.")


def apply_settings(
    db: Session,
    app: App,
    enabled: bool | None,
    min_severity: str | None,
    *,
    actor: str,
    tracker: str | None = None,
    repo: str | None = None,
) -> bool:
    """Change the opt-in, its lowest severity, the tracker and/or the GitHub repo the issues go
    to (repo: "" goes back to the linked repo). Turning it on, or moving it to another repo while
    on, checks the tracker (TrackerError when it can't be on). Returns whether anything changed;
    a change is logged."""
    if min_severity is not None and min_severity not in SEVERITIES:
        raise GitHubError("The lowest severity is critical or medium.")
    if actor == "mcp" and app.issue_tracker != GITHUB:
        # MCP only knows the GitHub switch; it must not start writing to another tracker.
        name = tracker_name(app.issue_tracker)
        raise GitHubError(f"This app sends issues to {name}. Change that in App settings.")
    new_tracker = tracker or app.issue_tracker
    moved = new_tracker != app.issue_tracker
    before = (
        app.github_issues,
        app.github_issues_min_severity,
        app.issue_tracker,
        app.issues_repo,
    )
    place = issues_repo(app)
    if repo is not None:
        picked = repo.strip().removeprefix("https://github.com/").strip("/").removesuffix(".git")
        # GitHub's own spelling of the name, so rows and links match what it sends back.
        app.issues_repo = check_repo(token(db), picked)["full_name"] if picked else None
    elsewhere = issues_repo(app) != place
    on = app.github_issues if enabled is None else enabled
    if on and (moved or elsewhere or not app.github_issues):
        check_can_turn_on(db, issues_repo(app), new_tracker)
        app.github_issues_paused = ""
    if elsewhere:
        app.github_issues_last = None  # the newest sync was in the other repo
    if moved:
        app.issue_tracker = new_tracker
        app.github_issues_paused = ""
        app.github_issues_last = None  # the newest sync was somewhere else
    if enabled is not None:
        app.github_issues = enabled
    if min_severity is not None:
        app.github_issues_min_severity = min_severity
    after = (
        app.github_issues,
        app.github_issues_min_severity,
        app.issue_tracker,
        app.issues_repo,
    )
    if after == before:
        return False
    floor = "critical only" if app.github_issues_min_severity == "critical" else "medium and up"
    what = f"on ({floor})" if app.github_issues else "off"
    log_event(
        db,
        "settings_changed",
        f"{app.name}: {tracker_name(app.issue_tracker)} issues turned {what}",
        app_id=app.id,
        actor=actor,
        data={
            "github_issues": app.github_issues,
            "min_severity": app.github_issues_min_severity,
            "tracker": app.issue_tracker,
            "repo": issues_repo(app) if app.issue_tracker == GITHUB else None,
        },
    )
    return True


def stop_on_unlink(app: App) -> None:
    """The repo was unlinked or changed: a GitHub sync stops (turn it on again for a new repo).
    Linear and Jira don't use the repo, and neither does GitHub with a repo picked for issues."""
    if app.issue_tracker != GITHUB or app.issues_repo:
        return
    app.github_issues = False
    app.github_issues_paused = ""


def queue_sync(db: Session, app: App, scan: Scan | None = None) -> Job | None:
    """Queue one sync for the app when it is on and has a repo; one waiting sync per app is
    enough. Never part of the scan, so a failed sync never fails the report."""
    if not sync_on(app):
        return None
    for job in db.scalars(select(Job).where(Job.kind == KIND, Job.status == "queued")):
        if job.payload.get("app_id") == app.id:
            return job
    payload: dict[str, Any] = {"app_id": app.id}
    if scan is not None:
        payload["scan_id"] = scan.id
    return enqueue(db, KIND, payload, max_attempts=1)


def queue_after_scan(db: Session, scan: Scan, app: App) -> Job | None:
    if scan.status not in ("done", "failed"):
        return None
    return queue_sync(db, app, scan)


def queue_for_changed(db: Session, findings: Iterable[Finding]) -> None:
    """A person ignored or reopened issues: sync the apps where one of them has a tracker issue,
    so it closes (or reopens) without waiting for the next report."""
    ids = [f.id for f in findings]
    if not ids:
        return
    app_ids = set(db.scalars(select(GithubIssue.app_id).where(GithubIssue.finding_id.in_(ids))))
    for app in db.scalars(select(App).where(App.id.in_(app_ids))):
        queue_sync(db, app)


def links(db: Session, findings: Iterable[Finding]) -> dict[int, dict[str, Any]]:
    """{finding id: {number, url}} for findings with a GitHub issue in the repo their app's
    issues go to now, while GitHub is the app's tracker (a finding shows one link: the one of
    its app's tracker)."""
    ids = [f.id for f in findings]
    if not ids:
        return {}
    rows = db.execute(
        select(GithubIssue.finding_id, GithubIssue.number, GithubIssue.url)
        .join(App, App.id == GithubIssue.app_id)
        .where(
            GithubIssue.finding_id.in_(ids),
            GithubIssue.tracker == GITHUB,
            App.issue_tracker == GITHUB,
            GithubIssue.repo
            == func.coalesce(App.issues_repo, case((App.repo_host == GITHUB, App.repo))),
            GithubIssue.state != "gone",
        )
    ).all()
    return {fid: {"number": num, "url": url} for fid, num, url in rows}


def tracker_links(db: Session, findings: Iterable[Finding]) -> dict[int, dict[str, Any]]:
    """{finding id: {tracker, key, url}} for findings with an issue in their app's current Linear
    or Jira. After a move to another team or project, the newest issue wins."""
    ids = [f.id for f in findings]
    if not ids:
        return {}
    rows = db.execute(
        select(GithubIssue.finding_id, GithubIssue.tracker, GithubIssue.key, GithubIssue.url)
        .join(App, App.id == GithubIssue.app_id)
        .where(
            GithubIssue.finding_id.in_(ids),
            GithubIssue.tracker != GITHUB,
            GithubIssue.tracker == App.issue_tracker,
            GithubIssue.state != "gone",
        )
        .order_by(GithubIssue.id)
    ).all()
    return {fid: {"tracker": tr, "key": key, "url": url} for fid, tr, key, url in rows}


def attach_report_links(db: Session, rows: list[dict[str, Any]]) -> None:
    """Set `github_issue` or `tracker_issue` on each report row from its findings (the lead's
    issue first)."""
    ids = {fid for r in rows for fid in r.get("finding_ids") or [r["id"]]}
    if not ids:
        return
    findings = list(db.scalars(select(Finding).where(Finding.id.in_(ids))))
    for field, found in (
        ("github_issue", links(db, findings)),
        ("tracker_issue", tracker_links(db, findings)),
    ):
        for r in rows:
            for fid in [r["id"], *(r.get("finding_ids") or [])]:
                if fid in found:
                    r[field] = found[fid]
                    break


def settings_out(app: App) -> dict[str, Any]:
    """The app's issues settings and newest sync, for MCP's get_app. tracker says where the
    issues go; no key or account detail is here."""
    return {
        "tracker": app.issue_tracker,
        "repo": issues_repo(app) if app.issue_tracker == GITHUB else None,
        "enabled": app.github_issues,
        "min_severity": app.github_issues_min_severity,
        "paused": app.github_issues_paused or None,
        "last_sync": app.github_issues_last,
    }
