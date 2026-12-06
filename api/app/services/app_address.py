"""Changing an app's address (App settings → Name and address, admins only; MCP
update_app_settings(url=...), which puts the app back to pending). The new address goes through the
SSRF guard's name and port checks like a new app, and nothing changes while a report of the app is
queued or running. What moves with it:
- pages to scan and a GraphQL endpoint on the old origin move to the same path on the new one; an
  OpenAPI file or test login URL on the old origin moves, one elsewhere stays;
- issues on the old origin (or the old bare host) move to the new one with an "address_changed"
  step on their timeline, so the next report at the new address keeps them open or fixes them
  instead of filing every issue twice. Evidence keeps the old address. An issue whose new place
  already has an issue stays where it is;
- the custom request header is from now on sent only to the new exact origin (or removed, when
  asked); preview patterns are checked again and any that no longer pass the rules are dropped;
- Gatus watches the new address from its next config sync (worker housekeeping, about 30 s), under
  the same endpoint, so uptime history runs on; the last score snapshot is cleared so the first
  report at the new address doesn't alert a score drop against the old one.
One settings_changed event records the old and new address. A repo-only app (no address yet)
gets its first address this way and becomes a normal app: Home is its page, nothing else moves.

Uses: app.models, app.services (app_copy.repoint, events, scans.LIVE,
test_accounts), core
(targets, findings, preview_patterns). Used by: app.routes.apps, app.mcptools.apps.
"""

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, AppPage, Finding, FindingEvent, Scan
from app.services import test_accounts
from app.services.app_copy import repoint
from app.services.app_lookup import find_app, taken
from app.services.events import log_event
from app.services.scans import LIVE
from core.findings import fingerprint
from core.preview_patterns import PatternInvalid
from core.preview_patterns import clean as clean_pattern
from core.targets import TargetBlocked, check_url, normalize_app_url

MOVED_EVENT = "address_changed"


class AddressRefused(Exception):
    """Why the address can't change; status is the HTTP status the dashboard gets."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Moved:
    old_url: str | None  # None: a repo-only app got its first address
    new_url: str
    pages_moved: int = 0
    pages_dropped: list[str] = field(default_factory=list)
    issues_moved: int = 0
    issues_kept: int = 0  # their new place already had an issue: left at the old address
    header: str = ""  # "sent to <origin>", "removed" or "" when there is none
    patterns_dropped: list[str] = field(default_factory=list)
    settings_dropped: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "old_url": self.old_url,
            "new_url": self.new_url,
            "pages_moved": self.pages_moved,
            "pages_dropped": self.pages_dropped,
            "issues_moved": self.issues_moved,
            "issues_kept": self.issues_kept,
            "custom_header": self.header,
            "preview_patterns_dropped": self.patterns_dropped,
            "settings_dropped": self.settings_dropped,
        }


def check_new_address(db: Session, app: App, url: str) -> tuple[str, str, int | None]:
    """The new origin, host and explicit port, or AddressRefused (422 the guard refuses it or it
    is unchanged, 409 another app has it or a report is running)."""
    try:
        origin, host, port = normalize_app_url(url)
        check_url(origin, [port] if port else [])
    except TargetBlocked as exc:
        raise AddressRefused(f"can't use this address: {exc}") from exc
    if origin == app.url:
        raise AddressRefused("that is already this app's address")
    other = find_app(db, url=origin, skip_id=app.id)
    if other is not None:
        message = str(taken(other, f"another app ({other.name}) already has this address"))
        raise AddressRefused(message, 409)
    live = db.scalar(select(Scan.id).where(Scan.app_id == app.id, Scan.status.in_(LIVE)).limit(1))
    if live is not None:
        raise AddressRefused(
            "a report of this app is queued or running; wait for it or cancel it first", 409
        )
    return origin, host, port


def _move_url_setting(value: str | None, old: str | None, new: str) -> str | None:
    """A URL setting on the old origin moves; anything else (a repo path, another host) stays."""
    if not value or not old or urlsplit(value).scheme not in ("http", "https"):
        return value
    return repoint(value, old, new) or value


def _new_location(loc: str, old: str, new: str, old_host: str, new_host: str) -> str | None:
    moved = repoint(loc, old, new)
    if moved is not None:
        return moved
    if old_host != new_host and loc.lower() == old_host:
        return new_host
    return None


def _move_issues(
    db: Session, app: App, old: str | None, new: str, old_host: str | None
) -> tuple[int, int]:
    if not old or not old_host or not app.host:
        return 0, 0  # a repo-only app's issues are in its repo: nothing to move
    rows = list(db.scalars(select(Finding).where(Finding.app_id == app.id)))
    taken = {f.fingerprint for f in rows}
    moved = kept = 0
    for f in rows:
        loc = _new_location(f.location, old, new, old_host, app.host)
        if loc is None:
            continue
        fp = fingerprint(app.id, f.check_id, loc)
        if fp in taken or db.scalar(select(Finding.id).where(Finding.fingerprint == fp)):
            kept += 1
            continue
        taken.discard(f.fingerprint)
        taken.add(fp)
        f.location, f.fingerprint = loc, fp
        db.add(FindingEvent(finding_id=f.id, kind=MOVED_EVENT))
        moved += 1
    return moved, kept


def change_address(
    db: Session,
    app: App,
    url: str,
    *,
    remove_header: bool = False,
    via: str = "dashboard",
    by: str = "",
    data: dict[str, Any] | None = None,
) -> Moved:
    """Move `app` to `url` (see the module text). via "mcp" puts it back to pending: an admin
    approves the new address in the dashboard before anything checks it."""
    origin, host, port = check_new_address(db, app, url)
    old, old_host = app.url, app.host
    out = Moved(old_url=old, new_url=origin)
    app.url, app.host = origin, host
    if port:
        app.allowed_ports = sorted({*(app.allowed_ports or []), port})

    pages: list[AppPage] = []
    for page in app.pages if old else []:
        moved = repoint(page.url, old, origin)
        if moved is None:
            out.pages_dropped.append(page.url)
        elif all(p.url != moved for p in pages):
            pages.append(AppPage(url=moved, label=page.label))
    out.pages_moved = len(pages)
    app.pages = pages or [AppPage(url=origin + "/", label="Home")]

    if app.graphql_url and old:
        gql = repoint(app.graphql_url, old, origin)
        if gql is None:
            out.settings_dropped.append(f"GraphQL endpoint {app.graphql_url}")
        app.graphql_url = gql
    app.openapi_path = _move_url_setting(app.openapi_path, old, origin)
    app.test_login_url = _move_url_setting(app.test_login_url, old, origin)
    if old:
        test_accounts.move(db, app, old, origin)

    if app.custom_header_value_enc:
        if remove_header:
            app.custom_header_name = app.custom_header_value_enc = None
            out.header = "removed"
        else:
            out.header = f"sent to {origin}"

    kept_patterns: list[str] = []
    for p in app.preview_patterns or []:
        try:
            ok = clean_pattern(p) == p
        except PatternInvalid:
            ok = False
        (kept_patterns if ok else out.patterns_dropped).append(p)
    if out.patterns_dropped:
        app.preview_patterns = kept_patterns

    out.issues_moved, out.issues_kept = _move_issues(db, app, old, origin, old_host)
    app.score_snapshot = None
    if via == "mcp":
        app.status = "pending"

    tail = "; waits for approval" if via == "mcp" else ""
    header = f"; custom request header {out.header}" if out.header else ""
    what = f"address changed from {old} to {origin}" if old else f"website address set to {origin}"
    log_event(
        db,
        "settings_changed",
        f"{app.name}: {what}{by}{tail}{header}",
        app_id=app.id,
        actor="mcp" if via == "mcp" else "user",
        data={**(data or {}), **out.as_dict()},
    )
    return out
