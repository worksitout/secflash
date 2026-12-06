"""A file uploaded in parts, for files too large for one request (a proxy in front may refuse a
request body over 100 MB). The browser says how large the file is and gets an upload id; each
part names the byte it starts at and is appended to one temporary file in the upload folder;
the last part hands that file to app.services.uploads.accept, the same checks a single-request
upload gets (size cap, kind by content, zip safety).

An upload id belongs to the person who started it: anyone else gets "not found". Parts must
arrive in order, each starting where the last one ended. The promised size is checked against
the size cap at the start and again with every part, and no part may pass it. The temporary
file's name is the random id made here, never anything the client sent. An upload with no part
for an hour is deleted with its file (sweep), and so is one that is refused.

Uses: app.services.uploads, app.models (UploadSession), core.uploads.
Used by: app.routes.upload_parts, worker.housekeeping (sweep).
"""

import hashlib
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Upload, UploadSession, User
from app.services import uploads
from app.services.uploads import UploadError
from core.uploads import MB

# What the browser is told to send per request, and the most one request may carry.
PART_BYTES = 50 * MB
PART_MAX = 64 * MB
# No part for this long: the upload lapses (the same age at which uploads.sweep deletes a
# file in the folder that no row names).
IDLE = timedelta(seconds=uploads.ORPHAN_SECONDS)
# Unfinished uploads one person may have; starting another drops their oldest.
MAX_OPEN = 2
_ID = re.compile(r"^[0-9a-f]{32}$")

NOT_FOUND = "No such upload. Start it again."
LAPSED = "This upload waited too long for its next part and was removed. Start it again."
BUSY = "Another part of this upload is still arriving."


def path_of(session_id: str) -> Path:
    if not _ID.match(session_id):
        raise ValueError("not an upload id")  # an id can't point outside the folder
    return uploads.folder() / (session_id + uploads.PART)


def start(
    db: Session,
    user: User,
    *,
    wanted: str,
    filename: str,
    size: int,
    app_id: int | None,
    name: str,
    project_id: int | None,
) -> UploadSession:
    """Open an upload of `size` bytes for this person: an empty temporary file and its row.
    The caller has run the checks a single-request upload runs before reading. Commits."""
    cap = uploads.max_bytes(db)
    if size < 1:
        raise UploadError("This file is empty.")
    if size > cap:
        raise UploadError(uploads.too_big(cap), 413)
    mine = select(UploadSession).where(UploadSession.user_id == user.id)
    open_now = list(db.scalars(mine.order_by(UploadSession.created_at, UploadSession.id)))
    now = utcnow()
    live = []
    for old in open_now:
        if old.expires_at <= now:
            _drop(db, old)
        else:
            live.append(old)
    for old in live[: max(0, len(live) - MAX_OPEN + 1)]:
        _drop(db, old)
    row = UploadSession(
        id=secrets.token_hex(16),
        user_id=user.id,
        wanted=wanted,
        filename=filename,
        target_app_id=app_id,
        name=name,
        project_id=project_id,
        total_bytes=size,
        received_bytes=0,
        expires_at=now + IDLE,
    )
    path_of(row.id).open("xb").close()
    db.add(row)
    db.commit()
    return row


def open_for_part(db: Session, session_id: str, user: User, offset: int) -> UploadSession:
    """The caller's upload, locked for this request, ready for the part that starts at
    `offset`. Refuses another person's id (404), a lapsed upload (410, deleted), a second part
    at the same time or the wrong offset (409, kept) and a size over the cap (413, deleted)."""
    mine = select(UploadSession).where(
        UploadSession.id == session_id, UploadSession.user_id == user.id
    )
    row = db.scalar(mine.with_for_update(skip_locked=True))
    if row is None:
        exists = db.scalar(mine.with_only_columns(UploadSession.id)) is not None
        db.rollback()
        raise UploadError(BUSY, 409) if exists else UploadError(NOT_FOUND, 404)
    if row.expires_at <= utcnow() or not path_of(row.id).is_file():
        discard(db, row)
        raise UploadError(LAPSED, 410)
    cap = uploads.max_bytes(db)
    if row.total_bytes > cap:
        discard(db, row)
        raise UploadError(uploads.too_big(cap), 413)
    if offset != row.received_bytes:
        expected = row.received_bytes
        db.rollback()
        raise UploadError(f"Part out of order: the next part starts at byte {expected}.", 409)
    return row


def part_done(db: Session, row: UploadSession, size: int, user: User) -> Upload | None:
    """`size` more bytes are on disk. Not the last part: note it and give the upload another
    hour. The last part: accept the file as a single-request upload is accepted and drop the
    row; a refusal deletes the file and the row. Commits."""
    row.received_bytes += size
    row.expires_at = utcnow() + IDLE
    if row.received_bytes < row.total_bytes:
        db.commit()
        return None
    part = path_of(row.id)
    session_id, size, digest = row.id, row.total_bytes, _sha256(part)
    wanted, filename, name = row.wanted, row.filename, row.name
    app_id, project_id = row.target_app_id, row.project_id
    db.delete(row)
    try:
        return uploads.accept(
            db,
            part,
            size=size,
            sha256=digest,
            wanted=wanted,
            filename=filename,
            user=user,
            app_id=app_id,
            name=name,
            project_id=project_id,
        )
    except BaseException:
        # accept rolled back (so the row is still there) and removed the file.
        _discard_id(db, session_id)
        raise


def discard(db: Session, row: UploadSession) -> None:
    """Delete an upload's temporary file and its row. Commits."""
    _discard_id(db, row.id)


def _discard_id(db: Session, session_id: str) -> None:
    db.rollback()
    left = db.get(UploadSession, session_id)
    if left is not None:
        db.delete(left)
    path_of(session_id).unlink(missing_ok=True)
    db.commit()


def abort(db: Session, session_id: str, user: User) -> None:
    """The person stops their own upload. Nothing happens for an id that isn't theirs."""
    row = db.get(UploadSession, session_id)
    if row is not None and row.user_id == user.id:
        discard(db, row)


def sweep(db: Session, *, now: datetime | None = None) -> int:
    """Delete every upload that had no part for an hour, with its file. Returns how many.
    Commits."""
    now = now or utcnow()
    lapsed = list(db.scalars(select(UploadSession).where(UploadSession.expires_at <= now)))
    for row in lapsed:
        _drop(db, row)
    db.commit()
    return len(lapsed)


def _drop(db: Session, row: UploadSession) -> None:
    path_of(row.id).unlink(missing_ok=True)
    db.delete(row)
    db.flush()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(MB):
            digest.update(chunk)
    return digest.hexdigest()
