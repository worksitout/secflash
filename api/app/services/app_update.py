"""An app's edit (PATCH /api/apps/:id): apply_update applies each setting sent, in a fixed
order, with a 422 in plain words for a bad one, and doesn't commit. Also the checks the add and
edit routes share: the repo (clean_repo, checked_repo), the project, the address (need_site).
Uses: app.services (github, github_issues, change_reviews, repo_hosts, alert_mute, events),
core (repo_hosts, scope, repo_scope, preview_patterns, request_header). Used by: app.routes.apps.
"""

import re
from urllib.parse import urlsplit

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, AppPage, Project
from app.schemas.apps import AppUpdate
from app.security.crypto import encrypt
from app.services import alert_mute, change_reviews, repo_hosts
from app.services.app_kind import NO_ADDRESS
from app.services.events import log_event
from app.services.github import REPO_RE, GitHubError, check_repo, token
from app.services.github_issues import apply_settings, stop_on_unlink
from core.preview_patterns import PatternInvalid
from core.preview_patterns import clean_all as clean_patterns
from core.repo_hosts import RepoError
from core.repo_scope import parse_repo_patterns
from core.request_header import HeaderInvalid
from core.request_header import check_name as check_header_name
from core.request_header import check_value as check_header_value
from core.scope import parse_patterns
from worker.jobs.trackers.base import TrackerError

BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


def need_site(app: App) -> tuple[str, str]:
    """The app's address and host; 400 for a repo-only app, which has neither."""
    if not app.url or not app.host:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, NO_ADDRESS)
    return app.url, app.host


def get_project(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(422, "no such project")
    return project


def clean_repo(raw: str) -> str:
    """A repo as owner/name, from that or a github.com link; 422 when it isn't one."""
    repo = raw.strip().removeprefix("https://github.com/").strip("/").removesuffix(".git")
    if not REPO_RE.match(repo):
        raise HTTPException(422, "Write the repo as owner/name, for example acme/webshop.")
    return repo


def checked_repo(db: Session, raw: str, host: str | None = None) -> str:
    """The repo's full name. With GitHub connected, GitHub must know it (as in App settings);
    without, only its form is checked and the code scan says to connect GitHub. A repo on
    another host is always checked there: that host must be connected."""
    if host and host != repo_hosts.GITHUB:
        try:
            name = repo_hosts.clean_repo(db, host, raw)
            return str(repo_hosts.backend(db, host).check_repo(name)["full_name"])
        except RepoError as exc:
            raise HTTPException(422, str(exc)) from exc
    repo = clean_repo(raw)
    try:
        tok = token(db)
    except GitHubError:
        return repo
    try:
        return str(check_repo(tok, repo)["full_name"])
    except GitHubError as exc:
        raise HTTPException(422, str(exc)) from exc


def graphql_endpoint(app: App, value: str) -> str | None:
    """The GraphQL endpoint to store: a path on the app ("/graphql") or a full URL on the app's own
    host (ZAP's active scan sends attacks there, so never another host). Empty clears it."""
    value = value.strip()
    if not value:
        return None
    url, host = need_site(app)
    if value.startswith("/") and not value.startswith("//"):
        value = url.rstrip("/") + value
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != host.lower():
        raise HTTPException(422, f"the GraphQL endpoint must be on {host}")
    return value


def set_custom_header(db: Session, app: App, name: str | None, value: str | None) -> None:
    """Set or clear the app's custom request header (core.request_header). An empty name clears
    it; a new name keeps the stored value unless a value is given. The value is encrypted and is
    never logged: the event names the header only."""
    if name is not None and not name.strip():
        app.custom_header_name = app.custom_header_value_enc = None
        log_event(
            db,
            "settings_changed",
            f"{app.name}: custom request header removed",
            app_id=app.id,
            actor="user",
        )
        return
    try:
        clean_name = check_header_name(name if name is not None else app.custom_header_name or "")
        if value is not None and value.strip():
            app.custom_header_value_enc = encrypt(check_header_value(value))
        elif not app.custom_header_value_enc:
            raise HeaderInvalid("Give the header's value.")
    except HeaderInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    app.custom_header_name = clean_name
    log_event(
        db,
        "settings_changed",
        f"{app.name}: custom request header {clean_name} set",
        app_id=app.id,
        actor="user",
    )


def apply_update(db: Session, app: App, body: AppUpdate) -> None:
    """Apply each setting the edit sent (None: left as it is). The caller has checked a member's
    fields and commits."""
    if body.name is not None:
        app.name = body.name.strip() or app.host or app.name
    if body.project_id is not None:
        _move_project(db, app, body.project_id)
    if body.repo is not None:
        _set_repo(db, app, body.repo, body.repo_host)
    if body.repo_branch is not None:
        _set_branch(app, body.repo_branch)
    if body.schedule_hours is not None:
        app.schedule_hours = body.schedule_hours
    if body.allowed_ports is not None:
        bad = [p for p in body.allowed_ports if not 1 <= p <= 65535]
        if bad:
            raise HTTPException(422, f"bad ports: {bad}")
        app.allowed_ports = sorted(set(body.allowed_ports))
    if body.dkim_selectors is not None:
        app.dkim_selectors = [s.strip() for s in body.dkim_selectors if s.strip()][:20]
    if body.key_pages is not None and (app.url or any(u.strip() for u in body.key_pages)):
        _set_key_pages(app, body.key_pages)
    _set_scan_settings(app, body)
    _set_trackers(db, app, body)
    _set_previews(db, app, body)
    if body.drift_checks is not None and body.drift_checks != app.drift_checks:
        app.drift_checks = body.drift_checks
        log_event(
            db,
            "settings_changed",
            f"{app.name}: hourly checks turned {'on' if app.drift_checks else 'off'}",
            app_id=app.id,
            actor="user",
        )
    if body.custom_header_name is not None or body.custom_header_value is not None:
        set_custom_header(db, app, body.custom_header_name, body.custom_header_value)
    if body.consent_reject_selector is not None:
        app.consent_reject_selector = body.consent_reject_selector.strip() or None
    if body.consent_accept_selector is not None:
        app.consent_accept_selector = body.consent_accept_selector.strip() or None
    _set_alert_mute(db, app, body)
    scope_fields = ("scope_include", "scope_exclude", "repo_include", "repo_exclude")
    if any(getattr(body, f) is not None for f in scope_fields):
        log_event(
            db, "scope_changed", f"{app.name}: scan scope changed", app_id=app.id, actor="user"
        )


def _move_project(db: Session, app: App, project_id: int) -> None:
    if app.parent_id is not None and project_id != app.project_id:
        raise HTTPException(422, "a preview stays in its parent app's project")
    app.project_id = get_project(db, project_id).id
    for preview in db.scalars(select(App).where(App.parent_id == app.id)):
        preview.project_id = app.project_id  # previews stay with their parent


def _set_repo(db: Session, app: App, raw: str, repo_host: str | None) -> None:
    """Link, change or unlink the app's repo. GitHub issues and pull request reviews stop when the
    repo is unlinked or changed."""
    repo = raw.strip().removeprefix("https://github.com/").strip("/")
    if not repo and not app.url:
        raise HTTPException(
            422,
            "A repo-only app needs its repo. Give it a website address first, or delete it.",
        )
    if not repo:
        app.repo = app.repo_branch = app.repo_last_sha = app.repo_tried_sha = None
        app.repo_host = repo_hosts.GITHUB
        stop_on_unlink(app)
        change_reviews.stop_on_unlink(app)
        return
    # The repo's host comes with it; a repo named alone is on GitHub, as it always was.
    new_host = repo_host or repo_hosts.GITHUB
    try:
        github = new_host == repo_hosts.GITHUB  # GitHub's own check says how to write it
        name = repo if github else repo_hosts.clean_repo(db, new_host, repo)
        found = repo_hosts.backend(db, new_host).check_repo(name)
    except RepoError as exc:
        raise HTTPException(422, str(exc)) from exc
    if found["full_name"] != app.repo or new_host != repo_hosts.host_key(app):
        app.repo_last_sha = app.repo_tried_sha = None
        stop_on_unlink(app)  # GitHub issues are turned on per repo (it must be private)
        change_reviews.stop_on_unlink(app)  # and so are pull request reviews
    app.repo = found["full_name"]
    app.repo_host = new_host


def _set_branch(app: App, raw: str) -> None:
    branch = raw.strip()
    # A branch name goes into GitHub API paths and git's command line: plain ref names only.
    if branch and (not BRANCH_RE.match(branch) or ".." in branch or branch.startswith("-")):
        raise HTTPException(422, "that isn't a valid branch name")
    app.repo_branch = branch or None


def _set_key_pages(app: App, key_pages: list[str]) -> None:
    origin, _ = need_site(app)  # a repo-only app has no pages
    pages = []
    for url in key_pages[:20]:
        url = url.strip()
        if not url.startswith(origin + "/") and url != origin:
            raise HTTPException(422, f"{url} is not on {origin}")
        pages.append(AppPage(url=url, label=""))
    if not pages:
        pages = [AppPage(url=origin + "/", label="Home")]
    app.pages = pages


def _set_scan_settings(app: App, body: AppUpdate) -> None:
    """What the checks read: the API description, the test login, the load test and the scope."""
    if body.openapi_path is not None:
        app.openapi_path = body.openapi_path.strip() or None
    if body.graphql_url is not None:
        app.graphql_url = graphql_endpoint(app, body.graphql_url)
    if body.test_login_url is not None:
        app.test_login_url = body.test_login_url.strip() or None
    if body.test_login_user is not None:
        app.test_login_user = body.test_login_user.strip() or None
    if body.test_login_pass is not None:
        app.test_login_pass_enc = encrypt(body.test_login_pass) if body.test_login_pass else None
    if body.test_login_type is not None:
        if body.test_login_type not in ("form", "json", "header"):
            raise HTTPException(422, "test_login_type must be form, json or header")
        app.test_login_type = body.test_login_type
    if body.load_max_users is not None:
        app.load_max_users = body.load_max_users
    if body.load_seconds is not None:
        app.load_seconds = body.load_seconds
    if body.scope_include is not None:
        app.scope_include = "\n".join(parse_patterns(body.scope_include)[:100])
    if body.scope_exclude is not None:
        app.scope_exclude = "\n".join(parse_patterns(body.scope_exclude)[:100])
    if body.repo_include is not None:
        app.repo_include = "\n".join(parse_repo_patterns(body.repo_include)[:100])
    if body.repo_exclude is not None:
        app.repo_exclude = "\n".join(parse_repo_patterns(body.repo_exclude)[:100])


def _set_trackers(db: Session, app: App, body: AppUpdate) -> None:
    """The issue tracker (app.services.github_issues) and pull request reviews."""
    if (
        body.github_issues is not None
        or body.github_issues_min_severity is not None
        or body.issue_tracker is not None
        or body.issues_repo is not None
    ):
        try:
            apply_settings(
                db,
                app,
                body.github_issues,
                body.github_issues_min_severity,
                actor="user",
                tracker=body.issue_tracker,
                repo=body.issues_repo,
            )
        except TrackerError as exc:
            raise HTTPException(422, str(exc)) from exc
    if body.pr_review is not None or body.pr_review_fail_on is not None:
        try:
            change_reviews.apply_settings(db, app, body.pr_review, body.pr_review_fail_on)
        except TrackerError as exc:
            raise HTTPException(422, str(exc)) from exc


def _set_previews(db: Session, app: App, body: AppUpdate) -> None:
    if body.preview_patterns is not None:
        if app.parent_id is not None:
            raise HTTPException(422, "a preview can't have previews of its own")
        try:
            app.preview_patterns = clean_patterns(body.preview_patterns)
        except PatternInvalid as exc:
            raise HTTPException(422, str(exc)) from exc
        log_event(
            db,
            "settings_changed",
            f"{app.name}: preview patterns set to {', '.join(app.preview_patterns) or 'none'}",
            app_id=app.id,
            actor="user",
        )
    if body.preview_days is not None:
        app.preview_days = body.preview_days


def _set_alert_mute(db: Session, app: App, body: AppUpdate) -> None:
    if body.alerts_mute is not None:
        try:
            alert_mute.apply(
                db, app, body.alerts_mute, body.alerts_muted_until, body.alerts_mute_down
            )
        except alert_mute.MuteInvalid as exc:
            raise HTTPException(422, str(exc)) from exc
    elif body.alerts_mute_down is not None or body.alerts_muted_until is not None:
        raise HTTPException(422, "give alerts_mute (off, forever or until) with the mute")
