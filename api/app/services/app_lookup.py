"""Finds the app that already holds an address or a repo, whatever state it is in: live, archived
or in Trash. The address is unique in the database, so adding, duplicating, previewing or
re-addressing must see all three, and say in plain words which one it ran into (an app in Trash
can be restored by an admin; the dashboard offers it).

Uses: app.models, app.visibility. Used by: app.routes (apps, app_copies), app.services
(app_address, previews), app.mcptools (apps, scans), app.main (AppTaken answer).
"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App
from app.visibility import INCLUDE_ARCHIVED, INCLUDE_TRASHED


class AppTaken(Exception):
    """The address or repo belongs to another app. `trashed_app_id` is set when that app is in
    Trash, so the dashboard can offer Restore."""

    def __init__(self, message: str, trashed_app_id: int | None = None) -> None:
        super().__init__(message)
        self.trashed_app_id = trashed_app_id


def find_app(
    db: Session,
    *,
    url: str | None = None,
    repo: str | None = None,
    skip_id: int | None = None,
    repo_host: str = "github",
) -> App | None:
    """The app with this address, or (with no address) the repo-only app for this repo on this
    host."""
    q = select(App).limit(1)
    if url:
        q = q.where(App.url == url)
    elif repo:
        q = q.where(
            App.url.is_(None), func.lower(App.repo) == repo.lower(), App.repo_host == repo_host
        )
    else:
        return None
    if skip_id is not None:
        q = q.where(App.id != skip_id)
    return db.scalar(q.execution_options(**{INCLUDE_TRASHED: True, INCLUDE_ARCHIVED: True}))


def taken(found: App, default: str) -> AppTaken:
    """Why `found` blocks the address: `default` for a live app, else where it is."""
    if found.deleted_at is not None:
        return AppTaken(
            "This app is in Trash. An admin can restore it in Settings → Trash.", found.id
        )
    if found.status == "archived":
        return AppTaken("This app is archived. An admin can restore it from the Archived list.")
    return AppTaken(default)
