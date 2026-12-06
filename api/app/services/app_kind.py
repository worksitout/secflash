"""Repo-only apps: an app with a GitHub repo, or made from an uploaded repo zip (code_source: it
has code and no repo), and no website address (App.url and App.host are None).
Only the code scan runs on one; uptime, previews, speed pages and every web check need an
address, so the places that need one ask here and answer plainly instead of crashing. Changing
the address (app.services.app_address) gives such an app a website and makes it a normal app.

Uses: app.models (App, Upload), core.uploads. Used by: app.routes (apps, app_copies, speed,
reports, hooks), app.services (scans, previews, deploy_hooks, sbom, repo_scan), app.mcptools
(apps, scans), worker.jobs.threats.inventory.
"""

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Upload
from core.uploads import REPO_ZIP
from core.uploads import code_source as _code_source

NO_ADDRESS = "This app has no website address."


def has_site(app: App) -> bool:
    return bool(app.url and app.host)


def has_zip_code(db: Session, app: App) -> bool:
    """Whether the app's code came as an uploaded repo zip: it has no linked repo and a repo
    zip was uploaded for it at some time (the uploads row stays after its file is deleted).
    App.upload_kind can't say: it is the kind of the newest file, and a mobile build uploaded
    after the zip changes it."""
    if app.repo:
        return False
    zips = select(Upload.id).where(Upload.app_id == app.id, Upload.kind == REPO_ZIP).limit(1)
    return db.scalar(zips) is not None


def code_source(db: Session, app: App) -> str:
    """What names the app's code: its linked repo, core.uploads.ZIP_CODE for an app whose code
    is an uploaded repo zip, "" when it has none. The stored SBOM and code scan are of this."""
    return _code_source(app.repo, has_zip_code(db, app))


def label(app: App) -> str:
    """What names the app in text and file names: its host, else its repo, else its name."""
    return app.host or app.repo or app.name


def file_label(app: App) -> str:
    """label() with only characters that are safe in a file name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", label(app)).strip("-") or "app"
