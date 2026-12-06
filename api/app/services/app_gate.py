"""The one answer to "may anything scan or monitor this app": the install isn't suspended
(app.services.suspension) and the app is active (not pending, not paused, not
archived, not in Trash: app.services.archive and trash). Every path that starts work on an app
asks here.

Uses: app.models.App, app.services.suspension. Used by: app.services.scans
(create_scan, so schedules, commits, hooks and MCP too), app.routes.hooks, worker.jobs (uptime,
tls).
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App
from app.services import suspension


def refusal(db: Session, app: App) -> str | None:
    """Why nothing may check this app right now, or None when it is open."""
    if suspension.is_suspended(db):
        return suspension.MESSAGE
    if app.deleted_at is not None:
        return "app is in Trash"
    if app.status != "active":
        return f"app is {app.status}"
    return None


def is_open(db: Session, app: App) -> bool:
    return refusal(db, app) is None


def watched_apps(db: Session) -> list[App]:
    """The apps uptime watches: open, and not previews (short-lived copies get no monitor)."""
    active = select(App).where(App.status == "active", App.parent_id.is_(None)).order_by(App.id)
    return [a for a in db.scalars(active) if is_open(db, a)]
