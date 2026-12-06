"""Uploaded files to scan: where they are kept, taking one in, starting its scan, and deleting it.

A file lands in one folder (core.config upload_dir, a volume the api and the worker both mount,
never served back) under a random name. Its content decides its kind (core.uploads). The file is
deleted as soon as its scan ends, whatever the outcome: by the worker's job when it finishes,
again here when the scan closes or is cancelled, and by the sweep for anything left behind. A
file whose scan never ran is deleted after 24 hours. The row stays, for the Logs.

Whether there is room for one more file (room): its size against the size cap and against the
disk the folder is on, and how many files already wait. "never" is a file no wait will make fit,
"later" one that fits once a waiting file's scan has ended.

Uses: core.uploads, core.config, app.models, app.services (scans, limits, events, projects).
Used by: app.routes (uploads, upload_parts), app.services (scans: close, upload_parts),
worker.jobs.uploads, worker.housekeeping (sweep).
"""

import logging
import re
import secrets
import shutil
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Job, Project, Scan, Upload, User
from app.services import limits
from app.services.events import log_event
from app.services.projects import default_project
from core import uploads as rules
from core.config import get_settings
from core.repo_hosts import host

log = logging.getLogger("secflash.uploads")

KEEP_UNREAD = timedelta(hours=24)
# A file in the folder that no row names (a stream that broke off): deleted once this old.
ORPHAN_SECONDS = 3600
PART = ".part"
SCAN_KIND = {rules.REPO_ZIP: "code_scan", rules.APK: "build_check", rules.IPA: "build_check"}
_NAME = re.compile(r"^[0-9a-f]{32}$")
_UNSAFE = re.compile(r"[^A-Za-z0-9._ ()+-]+")

NEEDS_FILE = (
    "This check reads an uploaded file, and the last one was deleted when its scan ended. "
    "Upload the file again to run it"
)


def has_repo_text(app: App) -> str:
    """Why a repo zip is refused for an app with a linked repo, naming the repo's host."""
    return (
        f"This app's code comes from its {host(app.repo_host).name} repo. Unlink the repo in "
        "App settings before uploading a zip of the code."
    )


BUSY = "A file uploaded for this app is still waiting for its scan. Wait for it, or cancel it."
# Files waiting at once, over the whole install: scans read them one at a time, and each may be
# as large as the size cap, so more than this would only fill the disk.
MAX_WAITING = 5
QUEUE_FULL = (
    f"{MAX_WAITING} uploaded files are already waiting for their scans. Upload this one when "
    "one of them has finished."
)
# Disk left free once a file is in: the rest of the box (the database, the unpacked tree of the
# file being scanned) needs it more.
DISK_RESERVE = 100 * rules.MB
DISK_FULL = (
    "The server's disk has too little free space for this file right now. Upload it when the "
    "files waiting for their scans have finished."
)


def disk_too_small(total: int) -> str:
    return f"This file is too large for this server: its disk holds {_size(total)} in all."


def _size(count: int) -> str:
    """ "40 GB", "1.5 GB", "512 MB"."""
    if count >= 1024 * rules.MB:
        gb = count / (1024 * rules.MB)
        return f"{gb:.0f} GB" if gb >= 10 else f"{gb:.1f} GB"
    return f"{count // rules.MB} MB"


@dataclass(frozen=True)
class Room:
    """Whether one more file fits. now: yes. later: not at the moment (waits_for says what it
    waits for). never: no wait helps. reason is the sentence for the person, status the HTTP
    status an upload refused for it answers with."""

    fits: Literal["now", "later", "never"]
    waits_for: Literal["slot", "disk"] | None = None
    reason: str = ""
    status: int = 200


class UploadError(Exception):
    """A refusal with the HTTP status a route answers with."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def folder() -> Path:
    path = Path(get_settings().upload_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def new_part() -> Path:
    """Where an arriving file is written before it is checked: a random name nobody chose."""
    return folder() / (secrets.token_hex(16) + PART)


def path_of(upload: Upload) -> Path:
    if not _NAME.match(upload.stored_name):
        raise ValueError("not an upload name")  # a row can't point outside the folder
    return folder() / upload.stored_name


def max_bytes(db: Session) -> int:
    """The largest file accepted: the install's setting, or the plan's limit when lower."""
    cap = get_settings().upload_max_mb
    plan = limits.get(db).upload_mb
    return (min(cap, plan) if plan is not None else cap) * rules.MB


def too_big(cap: int) -> str:
    return f"This file is larger than {cap // rules.MB} MB, the most one upload may be."


def clean_name(raw: str) -> str:
    """The file's own name without any folder, cut to plain characters."""
    base = raw.replace("\\", "/").rsplit("/", 1)[-1]
    return _UNSAFE.sub("_", base).strip(" .")[:120] or "upload"


def accept(
    db: Session,
    part: Path,
    *,
    size: int,
    sha256: str,
    wanted: str,
    filename: str,
    user: User,
    app_id: int | None = None,
    name: str = "",
    project_id: int | None = None,
) -> Upload:
    """Check a stored file, attach it to its app (a new app when app_id is None), and queue its
    scan. Commits. The file is removed again when anything refuses it."""
    from app.services.scans import ScanRefused, create_scan  # scans imports this module

    final: Path | None = None
    try:
        kind = rules.kind_of(rules.read_index(part))
        rules.check_wanted(kind, wanted)
        filename = clean_name(filename)
        check_room(db)
        app = _existing(db, app_id, kind) if app_id is not None else None
        if app is None:
            app = _new_app(db, name or Path(filename).stem, project_id)
        stored = secrets.token_hex(16)
        final = part.with_name(stored)
        part.rename(final)
        final.chmod(0o644)  # the worker runs as another user and has to read it
        upload = Upload(
            app_id=app.id,
            user_id=user.id,
            kind=kind,
            filename=filename,
            stored_name=stored,
            size_bytes=size,
            sha256=sha256,
        )
        db.add(upload)
        app.upload_kind = kind
        db.flush()
        scan = create_scan(
            db, app, trigger="upload", kinds=[SCAN_KIND[kind]], payload={"upload_id": upload.id}
        )
        upload.scan_id = scan.id
        log_event(db, "scan_started", f"{scan.kind} scan started", app_id=app.id, actor="user")
        log_event(
            db,
            "upload_added",
            f"{rules.LABEL[kind]} uploaded for {app.name}",
            app_id=app.id,
            actor="user",
            data={"upload_id": upload.id, "kind": kind, "size_bytes": size, "sha256": sha256},
        )
        db.commit()
        return upload
    except BaseException as exc:
        db.rollback()
        for path in (part, final):
            if path is not None:
                path.unlink(missing_ok=True)
        if isinstance(exc, rules.UploadRefused):
            raise UploadError(str(exc)) from exc
        if isinstance(exc, ScanRefused):
            raise UploadError(f"Can't scan this file: {exc}.", exc.status) from exc
        raise


def _disk() -> tuple[int, int] | None:
    """(bytes in all, bytes free) of the disk the upload folder is on; None when it can't be
    asked, and then the disk isn't part of the answer."""
    try:
        usage = shutil.disk_usage(folder())
    except OSError:
        return None
    return usage.total, usage.free


def room(db: Session, size: int | None = None) -> Room:
    """Is there room for one more file? With `size` (the file's bytes, known before it arrives)
    the size cap and the disk are asked too; without it only the number of files waiting."""
    disk = _disk() if size is not None else None
    if size is not None:
        cap = max_bytes(db)
        if size > cap:
            return Room("never", None, too_big(cap), 413)
        if disk is not None and size + DISK_RESERVE > disk[0]:
            return Room("never", None, disk_too_small(disk[0]), 413)
    waiting = db.scalar(select(func.count()).select_from(Upload).where(Upload.deleted_at.is_(None)))
    if (waiting or 0) >= MAX_WAITING:
        return Room("later", "slot", QUEUE_FULL, 429)
    if size is not None and disk is not None and size + DISK_RESERVE > disk[1]:
        return Room("later", "disk", DISK_FULL, 429)
    return Room("now")


def check_room(db: Session, size: int | None = None) -> None:
    """Refuse a file there is no room for (room): 429 when a wait helps, 413 when none does."""
    answer = room(db, size)
    if answer.fits != "now":
        raise UploadError(answer.reason, answer.status)


def _existing(db: Session, app_id: int, kind: str) -> App:
    app = db.get(App, app_id)
    if app is None:
        raise UploadError("app not found", 404)
    if kind == rules.REPO_ZIP and app.repo:
        raise UploadError(has_repo_text(app))
    waiting = db.scalar(
        select(Upload.id).where(Upload.app_id == app.id, Upload.deleted_at.is_(None)).limit(1)
    )
    if waiting is not None:
        raise UploadError(BUSY, 409)
    return app


def _new_app(db: Session, name: str, project_id: int | None) -> App:
    limits.check_app(db)
    project = db.get(Project, project_id) if project_id is not None else default_project(db)
    if project is None:
        raise UploadError("project not found", 404)
    app = App(
        project_id=project.id,
        name=name.strip()[:255] or "Uploaded app",
        url=None,
        host=None,
        repo=None,
        status="active",
        added_via="dashboard",
        schedule_hours=0,  # nothing to schedule: each scan of it needs a newer file
    )
    db.add(app)
    db.flush()
    log_event(
        db, "app_added", f"{app.name} added (from an uploaded file)", app_id=app.id, actor="user"
    )
    return app


def discard(db: Session, upload: Upload, state: str) -> None:
    """Delete the file and say so on its row. Safe to call twice."""
    try:
        path_of(upload).unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        log.warning("upload %s: file not deleted: %s", upload.id, type(exc).__name__)
        return  # the sweep tries again
    if upload.deleted_at is None:
        upload.state = state
        upload.deleted_at = utcnow()
        log_event(
            db,
            "upload_deleted",
            f"Uploaded file deleted ({_WHY[state]})",
            app_id=upload.app_id,
            data={"upload_id": upload.id, "state": state},
        )
    db.flush()


_WHY = {
    "scanned": "its scan ended",
    "failed": "its scan failed or was cancelled",
    "expired": "it was never scanned within 24 hours",
}


def close_for_scan(db: Session, scan: Scan) -> None:
    """A scan ended (done, failed or cancelled): its uploaded file goes now."""
    rows = select(Upload).where(Upload.scan_id == scan.id, Upload.deleted_at.is_(None))
    for upload in db.scalars(rows):
        discard(db, upload, _outcome(db, upload, scan))


def _outcome(db: Session, upload: Upload, scan: Scan) -> str:
    done = db.scalar(
        select(Job.id).where(
            Job.scan_id == scan.id, Job.kind == SCAN_KIND[upload.kind], Job.status == "done"
        )
    )
    return "scanned" if done is not None else "failed"


def sweep(db: Session, *, now: datetime | None = None) -> int:
    """Delete what should be gone: files whose scan has ended or was deleted, files never
    scanned within 24 hours, and files in the folder that no row names. Returns how many files
    it deleted. Commits."""
    now = now or utcnow()
    gone = 0
    live = ("queued", "running", "cancelling")
    for upload in list(db.scalars(select(Upload).where(Upload.deleted_at.is_(None)))):
        scan = db.get(Scan, upload.scan_id) if upload.scan_id else None
        if scan is None or scan.status not in live:
            discard(db, upload, _outcome(db, upload, scan) if scan else "failed")
        elif upload.created_at < now - KEEP_UNREAD:
            discard(db, upload, "expired")
        else:
            continue
        gone += 1
    db.commit()
    kept = set(db.scalars(select(Upload.stored_name).where(Upload.deleted_at.is_(None))))
    for path in folder().iterdir():
        try:
            old = time.time() - path.stat().st_mtime > ORPHAN_SECONDS
            if path.is_file() and path.name not in kept and old:
                path.unlink()
                gone += 1
        except OSError:
            continue
    return gone
