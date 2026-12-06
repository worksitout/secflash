"""Changing an app's state, all admin only: approve a pending app, pause and resume, archive and
restore from the archive (app.services.archive), and delete (a move to Trash, app.services.trash;
an admin restores it in Settings → Trash).

Uses: app.routes.apps (get_app, app_out), app.services (app_state, archive, trash).
Used by: app.main.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.routes.apps import app_out, get_app
from app.schemas.apps import AppOut
from app.services import app_state
from app.services.archive import ArchiveRefused, archive_app, unarchive_app
from app.services.trash import trash_app

router = APIRouter(prefix="/api/apps", tags=["apps"])


@router.post("/{app_id}/approve", response_model=AppOut)
def approve_app(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> AppOut:
    """Pending apps (added over MCP) can only be scanned once you approve them here."""
    app = get_app(db, app_id)
    try:
        app_state.approve(db, app)
    except app_state.StateRefused as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    db.commit()
    return app_out(db, app)


@router.post("/{app_id}/pause", response_model=AppOut)
def pause_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> AppOut:
    app = get_app(db, app_id)
    app_state.pause(db, app)
    db.commit()
    return app_out(db, app)


@router.post("/{app_id}/resume", response_model=AppOut)
def resume_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> AppOut:
    app = get_app(db, app_id)
    app_state.resume(db, app)
    db.commit()
    return app_out(db, app)


@router.post("/{app_id}/archive", response_model=AppOut)
def archive(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> AppOut:
    """Keep the app's issues, reports and history; stop scans, uptime, alerts and the rest."""
    app = get_app(db, app_id)
    try:
        archive_app(db, app)
    except ArchiveRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return app_out(db, app)


@router.post("/{app_id}/unarchive", response_model=AppOut)
def unarchive(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> AppOut:
    """Put an archived app back to the status it had."""
    app = get_app(db, app_id)
    try:
        unarchive_app(db, app)
    except ArchiveRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return app_out(db, app)


@router.delete("/{app_id}", status_code=204)
def delete_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> None:
    """Move an app (or reject a pending one) to Trash; it goes for good after 30 days."""
    trash_app(db, get_app(db, app_id))
    db.commit()
