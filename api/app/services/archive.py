"""Archive an app: it keeps its issues, reports and history and stops everything else. Archived is
a status, so app.services.app_gate already refuses it for scans, schedules, uptime, hourly checks
and alerts, and app.visibility leaves it out of Home, counts, Monitoring, the Gatus config and
plan limits until a page opens it on purpose. Restoring puts it back to the status it had.

Uses: app.models, app.services (scans, events, limits), app.visibility. Used by:
app.routes.app_archive.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Scan
from app.services import limits
from app.services.events import log_event
from app.services.scans import LIVE, cancel_scan
from app.visibility import ARCHIVED, INCLUDE_ARCHIVED

ARCHIVABLE = ("active", "paused")


class ArchiveRefused(Exception):
    pass


def _family(db: Session, app: App) -> list[App]:
    """The app and its previews: a preview follows its parent."""
    return [app, *db.scalars(select(App).where(App.parent_id == app.id))]


def archive_app(db: Session, app: App) -> None:
    if app.status == ARCHIVED:
        raise ArchiveRefused("this app is already archived")
    if app.status not in ARCHIVABLE:
        raise ArchiveRefused("approve or reject this app first")
    live = db.scalars(
        select(Scan).where(Scan.app_id.in_([a.id for a in _family(db, app)]), Scan.status.in_(LIVE))
    )
    for scan in live:
        cancel_scan(db, scan)
    for member in _family(db, app):
        member.archived_from = member.status
        member.status = ARCHIVED
    log_event(db, "app_archived", f"{app.name} archived", app_id=app.id, actor="user")
    db.flush()


def unarchive_app(db: Session, app: App) -> None:
    if app.status != ARCHIVED:
        raise ArchiveRefused("this app is not archived")
    limits.check_app(db)
    db.info[INCLUDE_ARCHIVED] = True
    for member in _family(db, app):
        member.status = member.archived_from or "active"
        member.archived_from = None
    log_event(
        db, "app_unarchived", f"{app.name} restored from the archive", app_id=app.id, actor="user"
    )
    db.flush()
