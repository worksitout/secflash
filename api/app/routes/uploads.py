"""Upload a file to scan: a repo as a zip, or a mobile build file (APK or IPA). For signed-in
people only, admin or member, like starting a scan; there is no MCP tool for it.

POST /api/uploads takes the file as the raw request body (not a form), so it is written to disk
chunk by chunk as it arrives and never held in memory. It is refused as soon as it passes the
size cap or doesn't start like a zip, then checked by its content (app.services.uploads), stored
under a random name and queued for its scan. With app_id it is a newer file for that app; without
one a new app is made for it. Nothing here ever sends a file back.
GET /api/apps/{id}/uploads lists an app's uploads: name, size, kind, state, which scan.
GET /api/uploads/room?size=N says, before a byte is sent, whether a file of that size fits now,
later (no free slot or too little free disk at the moment) or never (over the size cap, or more
than the disk holds). Read-only; the dashboard asks it before each file of a batch.

Uses: app.services (uploads, limits), core.uploads, app.deps. Used by: app.main.
"""

import hashlib
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import App, Upload, User
from app.services import limits, uploads
from core.uploads import ZIP_MAGIC

router = APIRouter(tags=["uploads"])
LISTED = 20


class UploadOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    app_id: int
    scan_id: int | None
    kind: str  # repo_zip, apk or ipa: decided by the file's content
    filename: str
    size_bytes: int
    sha256: str
    # stored (waiting for its scan), scanned, failed or expired: all but the first mean the
    # file is deleted.
    state: str
    created_at: datetime
    deleted_at: datetime | None


class RoomOut(BaseModel):
    # now: send it. later: no room at the moment, ask again. never: no wait will make it fit.
    fits: Literal["now", "later", "never"]
    # What a "later" file waits for: a free slot (files waiting for their scans) or disk space.
    waits_for: Literal["slot", "disk"] | None
    # Why not now, as a sentence for the person; empty when it fits.
    reason: str


def _precheck(db: Session, app_id: int | None, wanted: str, size: int | None = None) -> int:
    """What can be refused before a byte is read: no room (too many files waiting, or for a
    known size the size cap and the disk), the app, a file of its own still waiting, the plan's
    app limit. Returns the size cap."""
    uploads.check_room(db, size)
    if app_id is None:
        limits.check_app(db)
    else:
        app = db.get(App, app_id)
        if app is None:
            raise uploads.UploadError("app not found", 404)
        if wanted == "repo_zip" and app.repo:
            raise uploads.UploadError(uploads.has_repo_text(app))
        waiting = select(Upload.id).where(Upload.app_id == app_id, Upload.deleted_at.is_(None))
        if db.scalar(waiting.limit(1)) is not None:
            raise uploads.UploadError(uploads.BUSY, 409)
    return uploads.max_bytes(db)


@router.post("/api/uploads", response_model=UploadOut, status_code=201)
async def upload_file(
    request: Request,
    kind: Literal["repo_zip", "build"] = Query(description="What the file is"),
    filename: str = Query(max_length=300, description="The file's own name, shown back"),
    app_id: int | None = Query(default=None, description="A newer file for this app"),
    name: str = Query(default="", max_length=255, description="The new app's name"),
    project_id: int | None = Query(default=None, description="The new app's project"),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Upload:
    try:
        declared = request.headers.get("content-length", "")
        known = int(declared) if declared.isdigit() and int(declared) > 0 else None
        cap = await run_in_threadpool(_precheck, db, app_id, kind, known)
        if declared.isdigit() and int(declared) > cap:
            raise uploads.UploadError(uploads.too_big(cap), 413)
        part = uploads.new_part()
        digest = hashlib.sha256()
        size = 0
        try:
            with part.open("xb") as out:
                async for chunk in request.stream():
                    if size < len(ZIP_MAGIC):
                        head = ZIP_MAGIC[size : size + len(chunk)]
                        if chunk[: len(head)] != head:
                            raise uploads.UploadError("This file is not a zip archive.")
                    size += len(chunk)
                    if size > cap:
                        raise uploads.UploadError(uploads.too_big(cap), 413)
                    digest.update(chunk)
                    await run_in_threadpool(out.write, chunk)
            if size == 0:
                raise uploads.UploadError("No file arrived.")
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        return await run_in_threadpool(
            lambda: uploads.accept(
                db,
                part,
                size=size,
                sha256=digest.hexdigest(),
                wanted=kind,
                filename=filename,
                user=user,
                app_id=app_id,
                name=name,
                project_id=project_id,
            )
        )
    except uploads.UploadError as exc:
        raise HTTPException(exc.status, str(exc)) from exc


@router.get("/api/uploads/room", response_model=RoomOut)
def upload_room(
    size: int = Query(ge=1, description="The file's size in bytes"),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> RoomOut:
    """Whether a file of this size can be uploaded now, later or never, and why not."""
    answer = uploads.room(db, size)
    return RoomOut(fits=answer.fits, waits_for=answer.waits_for, reason=answer.reason)


@router.get("/api/apps/{app_id}/uploads", response_model=list[UploadOut])
def list_uploads(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[Upload]:
    """The app's newest uploads, newest first."""
    if db.get(App, app_id) is None:
        raise HTTPException(404, "app not found")
    rows = select(Upload).where(Upload.app_id == app_id).order_by(Upload.id.desc()).limit(LISTED)
    return list(db.scalars(rows))
