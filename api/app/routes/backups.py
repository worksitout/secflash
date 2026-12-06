"""Backups (Settings → General → Backups), admins only. GET /api/settings/backups lists the backup
files with whether a password is set, whether one is being made and how the last run went; PUT
.../password saves the backup password (write-only: no route returns it); POST queues a backup
and answers at once (the worker makes it, worker.jobs.backup); GET .../{kind}/{name}/file streams
one file from disk; DELETE .../{kind}/{name} removes one. The activity log names who did what by
their user, never the password.

Uses: app.services (backups, events), core.backup_format. Used by: app.main.
"""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.services import backups
from app.services.events import log_event

router = APIRouter(prefix="/api/settings/backups", tags=["backups"])

Kind = Literal["manual", "nightly"]


class BackupFileOut(BaseModel):
    kind: Kind
    name: str
    size: int
    created_at: datetime
    # The download link.
    file: str


class BackupRunOut(BaseModel):
    """How the last run went. error is pg_dump's last words when it failed; never a secret."""

    at: datetime
    kind: Kind
    ok: bool
    error: str


class BackupsOut(BaseModel):
    # False: no backup can be made until a password is saved.
    password_set: bool
    # True while a backup is waiting or being made.
    running: bool
    last_run: BackupRunOut | None
    files: list[BackupFileOut]


class PasswordIn(BaseModel):
    # No limits here: a refused value would be repeated in the validation answer. The service
    # checks the length and says so without the value.
    password: str


def _last(db: Session) -> BackupRunOut | None:
    found = backups.last_result(db)
    if not found:
        return None
    try:
        return BackupRunOut(
            at=found["at"],
            kind=found["kind"],
            ok=bool(found.get("ok")),
            error=str(found.get("error") or ""),
        )
    except (KeyError, ValueError):
        return None


def _out(db: Session) -> BackupsOut:
    return BackupsOut(
        password_set=backups.password_set(db),
        running=backups.waiting(db) is not None,
        last_run=_last(db),
        files=[
            BackupFileOut(
                kind=f.kind,
                name=f.name,
                size=f.size,
                created_at=f.created_at,
                file=f"/api/settings/backups/{f.kind}/{f.name}/file",
            )
            for f in backups.list_files()
        ],
    )


@router.get("", response_model=BackupsOut)
def read_backups(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> BackupsOut:
    return _out(db)


@router.put("/password", response_model=BackupsOut)
def save_password(
    body: PasswordIn, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> BackupsOut:
    """Save the backup password. Files made before keep the password they were made with."""
    changed = backups.password_set(db)
    try:
        backups.save_password(db, body.password, user)
    except backups.BackupRefused as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    what = "changed" if changed else "set"
    log_event(db, "settings_changed", f"Backup password {what}", actor="user", user=user)
    db.commit()
    return _out(db)


@router.post("", response_model=BackupsOut, status_code=status.HTTP_202_ACCEPTED)
def back_up_now(db: Session = Depends(get_db), user: User = Depends(admin_user)) -> BackupsOut:
    """Queue a backup. Asking while one is being made changes nothing."""
    try:
        backups.request_backup(db, "manual", user_id=user.id)
    except backups.BackupRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return _out(db)


@router.get(
    "/{kind}/{name}/file",
    response_class=FileResponse,
    responses={200: {"content": {"application/octet-stream": {}}, "description": "The file."}},
)
def download_backup(
    kind: Kind, name: str, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> FileResponse:
    path = backups.path_of(kind, name)
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no backup file with this name")
    log_event(db, "backup_downloaded", f"Backup downloaded: {name}", actor="user", user=user)
    db.commit()
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=name,
        headers={"Cache-Control": "no-store"},
    )


@router.delete("/{kind}/{name}", response_model=BackupsOut)
def delete_backup(
    kind: Kind, name: str, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> BackupsOut:
    if not backups.delete_file(kind, name):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no backup file with this name")
    log_event(db, "backup_deleted", f"Backup deleted: {name}", actor="user", user=user)
    db.commit()
    return _out(db)
