"""Trash: deleting an app, a project or a report moves it here for 30 days. Nothing else changes
(its issues, scans and events stay as they were), and app.visibility hides it from every read, so
it is gone for scans, uptime, alerts, counts, exports and MCP. An admin restores it or deletes it
for good; the daily cleanup deletes what has been here 30 days, through the same delete code as
before (the database cascades).

A trashed project takes its apps along, and a trashed app its previews: they carry
`deleted_with` ("project:3", "app:7") so restoring the parent brings back exactly those, not
apps trashed on their own earlier. A report still going is cancelled first.

Uses: app.models, app.services (scans, app_copy, projects, events, limits, actor, mcp_danger),
app.visibility.
Used by: app.routes (apps, projects, scans, trash), app.mcptools.danger, worker.maintenance
(daily purge).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Project, Scan, User
from app.services import limits
from app.services.actor import actor_id, person_name
from app.services.app_copy import remove_app
from app.services.events import log_event
from app.services.mcp_danger import log_danger
from app.services.projects import remove_project
from app.services.scans import FINISHED, LIVE, cancel_scan, delete_scan, maybe_close_scan
from app.visibility import INCLUDE_ARCHIVED, INCLUDE_TRASHED

KEEP_DAYS = 30
CLEANUP = "cleanup"
Kind = Literal["app", "project", "report"]
Row = App | Project | Scan


class TrashRefused(Exception):
    pass


@dataclass(frozen=True)
class TrashItem:
    kind: Kind
    id: int
    name: str
    note: str
    deleted_at: datetime
    deleted_by: int | None
    deleted_by_name: str
    purge_at: datetime


def _see_everything(db: Session) -> None:
    db.info[INCLUDE_TRASHED] = True
    db.info[INCLUDE_ARCHIVED] = True


def _stamp(row: Row, with_: str | None = None, *, by: int | None) -> None:
    row.deleted_at = utcnow()
    row.deleted_by = by
    if isinstance(row, App):
        row.deleted_with = with_


def _clear(row: Row) -> None:
    row.deleted_at = None
    row.deleted_by = None
    if isinstance(row, App):
        row.deleted_with = None


def _log(db: Session, kind: str, message: str, app_id: int | None = None) -> None:
    log_event(db, kind, message, app_id=app_id, actor="user")


# --- moving things into Trash ---------------------------------------------------------------


def trash_app(
    db: Session, app: App, *, with_: str | None = None, token: tuple[int, str] | None = None
) -> None:
    """Move an app and its previews to Trash. `token`: the MCP danger-zone token that did it
    (id, name), so the log names it instead of a person in the dashboard."""
    by = actor_id(db)
    db.info[INCLUDE_ARCHIVED] = True
    previews = list(db.scalars(select(App).where(App.parent_id == app.id)))
    ids = [app.id, *(p.id for p in previews)]
    for scan in list(db.scalars(select(Scan).where(Scan.app_id.in_(ids), Scan.status.in_(LIVE)))):
        cancel_scan(db, scan, actor="mcp" if token else "user")
    _stamp(app, with_, by=by)
    for preview in previews:
        _stamp(preview, f"app:{app.id}", by=by)
    if token:
        log_danger(
            db,
            "app_trashed",
            f"{app.name} moved to Trash",
            token=token,
            permission="manage",
            target=f"app {app.id}",
            app_id=app.id,
        )
    else:
        _log(db, "app_trashed", f"{app.name} moved to Trash", app.id)
    db.flush()


def trash_project(db: Session, project: Project) -> None:
    if db.scalar(select(Project.id).where(Project.id != project.id).limit(1)) is None:
        raise TrashRefused("the last project can't be deleted")
    db.info[INCLUDE_ARCHIVED] = True
    apps = select(App).where(App.project_id == project.id, App.parent_id.is_(None))
    for app in list(db.scalars(apps.order_by(App.id))):
        trash_app(db, app, with_=f"project:{project.id}")
    _stamp(project, by=actor_id(db))
    _log(db, "project_trashed", f"Project {project.name} moved to Trash")
    db.flush()


def trash_report(db: Session, scan: Scan) -> None:
    """Move a report to Trash. One still going is cancelled first."""
    if scan.status in LIVE:
        cancel_scan(db, scan)
    _stamp(scan, by=actor_id(db))
    _log(db, "scan_trashed", f"{scan.kind} scan #{scan.id} moved to Trash", scan.app_id)
    db.flush()


# --- bringing them back ---------------------------------------------------------------------


def _restore_app(db: Session, app: App) -> None:
    limits.check_app(db)
    _clear(app)
    for preview in db.scalars(select(App).where(App.deleted_with == f"app:{app.id}")):
        _clear(preview)
    for scan in db.scalars(select(Scan).where(Scan.app_id == app.id, Scan.status.in_(LIVE))):
        maybe_close_scan(db, scan)  # one that was still stopping when it went into Trash
    _log(db, "app_restored", f"{app.name} restored from Trash", app.id)


def restore(db: Session, kind: Kind, item_id: int) -> None:
    row = _trashed(db, kind, item_id)
    if isinstance(row, App):
        if db.scalar(select(Project.deleted_at).where(Project.id == row.project_id)) is not None:
            raise TrashRefused("Restore this app's project first.")
        _restore_app(db, row)
    elif isinstance(row, Project):
        _clear(row)
        for app in list(db.scalars(select(App).where(App.deleted_with == f"project:{row.id}"))):
            _restore_app(db, app)
        _log(db, "project_restored", f"Project {row.name} restored from Trash")
    else:
        if db.scalar(select(App.deleted_at).where(App.id == row.app_id)) is not None:
            raise TrashRefused("Restore this report's app first.")
        _clear(row)
        _log(db, "scan_restored", f"{row.kind} scan #{row.id} restored from Trash", row.app_id)
    db.flush()


# --- deleting for good ----------------------------------------------------------------------


def _forever(db: Session, row: Row, *, cleanup: bool) -> None:
    actor = "system" if cleanup else "user"
    why = f"deleted for good: {KEEP_DAYS} days in Trash" if cleanup else "deleted from Trash"
    if isinstance(row, App):
        event = remove_app(db, row, actor=actor, why=why)
    elif isinstance(row, Project):
        apps = select(App).where(App.project_id == row.id, App.parent_id.is_(None))
        for app in list(db.scalars(apps)):
            remove_app(db, app, actor=actor, why=why)
        event = remove_project(db, row, actor=actor, why=why)
    else:
        if row.status not in FINISHED:
            row.status = "cancelled"  # it was stopping when it went into Trash
        event = delete_scan(db, row, actor=actor)
    if cleanup:
        event.user_name = CLEANUP


def delete_forever(db: Session, kind: Kind, item_id: int) -> None:
    _forever(db, _trashed(db, kind, item_id), cleanup=False)


def purge_expired(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Delete for good what has been in Trash KEEP_DAYS. Returns how many of each went."""
    cutoff = (now or utcnow()) - timedelta(days=KEEP_DAYS)
    done = {"trash_reports": 0, "trash_apps": 0, "trash_projects": 0}
    _see_everything(db)
    try:
        for scan in list(db.scalars(select(Scan).where(Scan.deleted_at < cutoff))):
            _forever(db, scan, cleanup=True)
            done["trash_reports"] += 1
        apps = select(App).where(App.deleted_at < cutoff, App.parent_id.is_(None))
        for app in list(db.scalars(apps)):
            _forever(db, app, cleanup=True)
            done["trash_apps"] += 1
        for project in list(db.scalars(select(Project).where(Project.deleted_at < cutoff))):
            live = select(App.id).where(App.project_id == project.id, App.deleted_at.is_(None))
            if db.scalar(live.limit(1)) is not None:
                continue  # an app was put back into it
            _forever(db, project, cleanup=True)
            done["trash_projects"] += 1
        db.commit()
    finally:
        db.info.pop(INCLUDE_TRASHED, None)  # the rest of the cleanup must not touch Trash
    return {k: v for k, v in done.items() if v}


# --- reading ---------------------------------------------------------------------------------


def _trashed(db: Session, kind: Kind, item_id: int) -> Row:
    _see_everything(db)
    row: Row | None
    if kind == "app":
        row = db.get(App, item_id)
    elif kind == "project":
        row = db.get(Project, item_id)
    else:
        row = db.get(Scan, item_id)
    if row is None or row.deleted_at is None:
        raise TrashRefused("This is not in Trash.")
    return row


def _item(kind: Kind, row: Row, name: str, note: str, who: dict[int, str]) -> TrashItem:
    assert row.deleted_at is not None
    return TrashItem(
        kind=kind,
        id=row.id,
        name=name,
        note=note,
        deleted_at=row.deleted_at,
        deleted_by=row.deleted_by,
        deleted_by_name=who.get(row.deleted_by or 0, ""),
        purge_at=row.deleted_at + timedelta(days=KEEP_DAYS),
    )


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def items(db: Session) -> list[TrashItem]:
    """What is in Trash, newest first. Apps that went along with a project, and previews that
    went along with an app, are counted on that row instead of listed."""
    _see_everything(db)
    who = {u.id: person_name(u) for u in db.scalars(select(User))}
    gone = list(db.scalars(select(App).where(App.deleted_at.is_not(None))))
    along: dict[str, int] = {}
    for app in gone:
        if app.deleted_with:
            along[app.deleted_with] = along.get(app.deleted_with, 0) + 1
    out: list[TrashItem] = []
    for app in (a for a in gone if not a.deleted_with):
        previews = along.get(f"app:{app.id}", 0)
        note = f"and {_plural(previews, 'preview')}" if previews else (app.url or app.repo or "")
        out.append(_item("app", app, app.name, note, who))
    for project in db.scalars(select(Project).where(Project.deleted_at.is_not(None))):
        apps = along.get(f"project:{project.id}", 0)
        note = f"with {_plural(apps, 'app')}" if apps else ""
        out.append(_item("project", project, project.name, note, who))
    app_names = dict(db.execute(select(App.id, App.name)).all())
    for scan in db.scalars(select(Scan).where(Scan.deleted_at.is_not(None))):
        label = f"{scan.kind} report #{scan.id}"
        out.append(_item("report", scan, label, app_names.get(scan.app_id, ""), who))
    return sorted(out, key=lambda i: i.deleted_at, reverse=True)
