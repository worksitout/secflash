"""Preview apps: a short-lived child of an app for a staging or PR preview address, so attack-style
tests can run against a copy and CI can check a preview before merge.

A preview copies its parent's settings like Duplicate does (pages moved to the preview's address),
never its schedule, GitHub issues or alert channel rules, and gets no uptime monitor. Its host must
match one of the parent's preview patterns (core.preview_patterns; set by an admin in the
dashboard, the approval in advance) to start at once, also over MCP. Patterns name hosts only, so
a port the parent doesn't allow never counts as approved. Over MCP anything else waits as pending,
like any app added there; in the dashboard an admin may make a preview at any address (they can
add any app), a member only at a matching one. The address goes through the SSRF guard
either way. A preview with the same address that is still there is reused (and kept for the full
time again). The daily cleanup deletes expired previews with their issues and reports. A
repo-only app (no website address) can't have previews: there is no site to copy.

Uses: app.models, app.services (app_copy, app_kind, events, actor), core (preview_patterns,
targets).
Used by: app.routes.app_copies, app.mcptools.scans, worker.maintenance.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App
from app.services.actor import actor_id
from app.services.app_copy import copy_settings, remove_app
from app.services.app_kind import NO_ADDRESS
from app.services.app_lookup import find_app, taken
from app.services.events import log_event
from core.preview_patterns import first_match
from core.targets import TargetBlocked, check_url, normalize_app_url

MAX_DAYS = 30
KEEP_DAYS = 7


class PreviewRefused(Exception):
    """Why a preview can't be made; status is the HTTP status the dashboard gets."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Made:
    app: App
    created: bool  # False: an existing preview with this address was reused
    matched: str | None  # the pattern the host matched, None when it matched none


def _origin(url: str) -> tuple[str, str, int | None]:
    try:
        origin, host, port = normalize_app_url(url)
        check_url(origin, [port] if port else [])
    except TargetBlocked as exc:
        raise PreviewRefused(f"can't add this preview: {exc}") from exc
    return origin, host, port


def make_preview(
    db: Session,
    parent: App,
    url: str,
    *,
    days: int | None = None,
    via: str = "dashboard",
    admin: bool = False,
    now: datetime | None = None,
    by: str = "",
    data: dict[str, Any] | None = None,
) -> Made:
    """Make (or reuse) a preview of `parent` at `url`. via "mcp": a host outside the parent's
    patterns makes a pending preview; via the dashboard only an admin may use such a host."""
    now = now or utcnow()
    if parent.parent_id is not None:
        raise PreviewRefused("a preview can't have previews of its own; use its parent app")
    if parent.status == "pending":
        raise PreviewRefused("approve the app first; a pending app can't have previews")
    if not parent.url:
        raise PreviewRefused(f"{NO_ADDRESS} A preview is a copy of a website.", 400)
    days = parent.preview_days if days is None else days
    if not 1 <= days <= MAX_DAYS:
        raise PreviewRefused(f"a preview lives 1 to {MAX_DAYS} days")
    origin, host, port = _origin(url)
    matched = first_match(host, list(parent.preview_patterns or []))
    if port and port not in (parent.allowed_ports or []):
        matched = None  # it would land in allowed_ports, and from there be scanned
    existing = find_app(db, url=origin)
    if existing is not None:
        if existing.parent_id != parent.id or existing.deleted_at or existing.status == "archived":
            message = str(taken(existing, "an app with this address is already added"))
            raise PreviewRefused(message, 409)
        existing.expires_at = max(existing.expires_at or now, now + timedelta(days=days))
        db.flush()
        return Made(existing, False, matched)
    if matched is None and via != "mcp" and not admin:
        raise PreviewRefused(
            f"{origin} doesn't match a preview pattern of {parent.name} and a port it allows. An "
            "admin sets the patterns in App settings → Previews.",
            403,
        )
    pending = matched is None and via == "mcp"
    preview = App(
        project_id=parent.project_id,
        name=host[:255],
        url=origin,
        host=host,
        status="pending" if pending else "active",
        added_via=via,
        allowed_ports=[port] if port else [],
        parent_id=parent.id,
        expires_at=now + timedelta(days=days),
        created_by=actor_id(db),
        schedule_hours=0,
    )
    db.add(preview)
    db.flush()
    copy_settings(db, parent, preview, full=True, preview=True)
    how = f"matches {matched}" if matched else ("waits for approval" if pending else "by an admin")
    log_event(
        db,
        "app_added",
        f"Preview {host} of {parent.name} added{by} ({how})",
        app_id=preview.id,
        actor="mcp" if via == "mcp" else "user",
        data={**(data or {}), "parent_id": parent.id, "pattern": matched, "days": days},
    )
    return Made(preview, True, matched)


def keep(app: App, *, now: datetime | None = None, days: int = KEEP_DAYS) -> datetime:
    """Keep a preview `days` longer (from its expiry, or from now when that has passed), at most
    MAX_DAYS from now. Returns the new expiry."""
    now = now or utcnow()
    longer = max(app.expires_at or now, now) + timedelta(days=days)
    app.expires_at = min(longer, now + timedelta(days=MAX_DAYS))
    return app.expires_at


def may_keep(app: App, user_id: int, is_admin: bool) -> bool:
    """Admins, or the person who made the preview."""
    return is_admin or (app.created_by is not None and app.created_by == user_id)


def expire_previews(db: Session, now: datetime | None = None) -> int:
    """Delete every preview past its expiry, with its issues and reports (the app delete path).
    Returns how many went."""
    now = now or utcnow()
    gone = list(
        db.scalars(
            select(App).where(
                App.parent_id.is_not(None), App.expires_at.is_not(None), App.expires_at <= now
            )
        )
    )
    for app in gone:
        remove_app(db, app, actor="system", why="deleted: the preview expired")
    return len(gone)
