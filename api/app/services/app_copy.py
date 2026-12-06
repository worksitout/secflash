"""Copying an app's settings to a new app (Duplicate, and a preview's copy of its parent), and
removing an app. A copy takes the settings, never the data: pages to scan (moved to the new
address; a page on another address is dropped), scope globs, repo and branch, test login and
custom request header (the encrypted password and header value are copied as they are, never
decrypted), schedule, API files, load test defaults, extra ports, DKIM selectors and preview
patterns, and the new app joins every alert channel rule
that lists the old one (a preview takes neither its parent's schedule, patterns nor rules).
Issues, reports, uptime history and SBOMs stay with the old app. A member's copy takes only the
settings a member may change (app.services.roles.MEMBER_APP_FIELDS); the rest is named so the
dashboard can say so.

Uses: app.models (App, AppPage, ChannelRule), app.services.events.
Used by: app.routes.app_copies, app.routes.apps (delete), app.services.previews.
"""

from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, AppPage, ChannelRule, Event
from app.services.events import log_event

# What an admin's copy takes beyond a member's, in the words the dashboard shows when a member's
# copy left them out (App settings block names).
ADMIN_SETTINGS = (
    "schedule and ports",
    "pages to scan",
    "scan scope",
    "GitHub repo and repo scope",
    "API files",
    "load test defaults",
    "test login",
    "custom request header",
    "preview patterns",
    "alert channel rules",
)


def repoint(url: str | None, old_origin: str | None, new_origin: str | None) -> str | None:
    """The same path on the new origin when `url` is on the old one; None when it isn't (a page
    or endpoint on another address can't move with the copy) or either app has no address (a
    repo-only app)."""
    if not url or not old_origin or not new_origin:
        return None
    old = old_origin.rstrip("/")
    if url == old:
        return new_origin.rstrip("/")
    if url.startswith(old + "/") or url.startswith(old + "?") or url.startswith(old + "#"):
        return new_origin.rstrip("/") + url[len(old) :]
    return None


def _repoint_or_keep(
    value: str | None, old_origin: str | None, new_origin: str | None
) -> str | None:
    """A setting that may be a URL or something else (a repo path): a URL on the old origin
    moves, a URL elsewhere is dropped, anything that isn't a URL stays as it is."""
    if not value:
        return value
    if urlsplit(value).scheme in ("http", "https"):
        return repoint(value, old_origin, new_origin)
    return value


def copy_settings(
    db: Session, src: App, dst: App, *, full: bool, preview: bool = False
) -> list[str]:
    """Copy src's settings onto dst (a new app, already flushed so it has an id). full: an
    admin's copy (every setting); else a member's (only what a member may change). preview: dst
    is a preview of src (app.services.previews): no schedule, no preview patterns and no channel
    rules (a preview's alerts are off unless a rule picks it). Returns the settings left out,
    empty for a full copy."""
    dst.dkim_selectors = list(src.dkim_selectors or [])
    home = [AppPage(url=dst.url + "/", label="Home")] if dst.url else []
    if not full:
        dst.pages = home
        return list(ADMIN_SETTINGS)
    old, new = src.url, dst.url
    dst.schedule_hours = 0 if preview else src.schedule_hours
    dst.uptime_minutes = None if preview else src.uptime_minutes
    dst.drift_checks = src.drift_checks
    dst.allowed_ports = sorted(set(src.allowed_ports or []) | set(dst.allowed_ports or []))
    pages: list[AppPage] = []
    for page in src.pages:
        moved = repoint(page.url, old, new)
        if moved is not None and all(p.url != moved for p in pages):
            pages.append(AppPage(url=moved, label=page.label))
    dst.pages = pages or home
    dst.scope_include = src.scope_include
    dst.scope_exclude = src.scope_exclude
    dst.repo = src.repo
    dst.repo_host = src.repo_host  # the repo's host goes with it (GitHub, GitLab or Bitbucket)
    dst.repo_branch = src.repo_branch
    dst.repo_last_sha = dst.repo_tried_sha = None  # the copy's first code scan is its own
    dst.repo_include = src.repo_include
    dst.repo_exclude = src.repo_exclude
    dst.openapi_path = _repoint_or_keep(src.openapi_path, old, new)
    dst.graphql_url = repoint(src.graphql_url, old, new)
    dst.test_login_url = _repoint_or_keep(src.test_login_url, old, new)
    dst.test_login_user = src.test_login_user
    dst.test_login_pass_enc = src.test_login_pass_enc  # still encrypted; never read here
    dst.test_login_type = src.test_login_type
    # The custom request header goes with it, still encrypted (to a preview too: that is how a
    # protected preview is reached). It is only ever sent to dst's own origin.
    dst.custom_header_name = src.custom_header_name
    dst.custom_header_value_enc = src.custom_header_value_enc
    dst.consent_reject_selector = src.consent_reject_selector
    dst.consent_accept_selector = src.consent_accept_selector
    dst.load_max_users = src.load_max_users
    dst.load_seconds = src.load_seconds
    if not preview:
        dst.preview_patterns = list(src.preview_patterns or [])
        dst.preview_days = src.preview_days
        join_channel_rules(db, src.id, dst.id)
    return []


def join_channel_rules(db: Session, src_id: int, dst_id: int) -> int:
    """Add dst to every channel rule that picks src. Rules for all apps take it anyway."""
    changed = 0
    for rule in db.scalars(select(ChannelRule).where(ChannelRule.all_apps.is_(False))):
        ids = list(rule.app_ids or [])
        if src_id in ids and dst_id not in ids:
            rule.app_ids = sorted([*ids, dst_id])  # a new list, so the JSON column sees it
            changed += 1
    return changed


def remove_app(db: Session, app: App, *, actor: str = "user", why: str = "removed") -> Event:
    """Delete an app with its scans, issues, reports, uptime history and SBOMs (the database
    cascades). Logged first, linked to the app so the log keeps its name."""
    event = log_event(db, "app_removed", f"{app.name} {why}", app_id=app.id, actor=actor)
    db.delete(app)
    db.flush()
    return event
