"""The Schedules page over the API. Everyone logged in reads when each thing runs; only an admin
changes a timing, and each change logs who made it. The limits are enforced here as well as in the
picker (app.services.schedules), and attack-style checks are refused by name. Reports, audits and
the weekly digest are read-only here: they're set where they already live.

Uses: app.schemas.schedules, app.services (schedule_board, schedules, events), core.schedules,
core.uptime. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import App, Server, User
from app.schemas.schedules import ScheduleBoard, ScheduleIn
from app.services import schedule_board, schedules
from app.services.events import log_event
from core import uptime
from core.schedules import every_words

router = APIRouter(prefix="/api/schedules", tags=["schedules"])


def _changed(label: str, old: int, new: int) -> str:
    return f"{label} schedule changed from {every_words(old)} to {every_words(new)}"


@router.get("", response_model=ScheduleBoard)
def read_schedules(db: Session = Depends(get_db), _: User = Depends(current_user)) -> Any:
    return schedule_board.board(db)


def _save_uptime(
    db: Session, row: App | Server, value: int | None, app_id: int | None = None
) -> None:
    try:
        schedules.check_uptime(row.name, value)
    except schedules.ScheduleInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    old = uptime.effective(row.uptime_minutes)
    row.uptime_minutes = value
    new = uptime.effective(value)
    if old != new:
        message = (
            f"Uptime of {row.name} schedule changed from {uptime.check_every(old)} to "
            f"{uptime.check_every(new)}"
        )
        log_event(db, "settings_changed", message, app_id=app_id, actor="user")
    db.commit()


@router.put("/uptime/apps/{app_id}", response_model=ScheduleBoard)
def save_app_uptime(
    app_id: int, body: ScheduleIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> Any:
    app = db.get(App, app_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "app not found")
    if app.parent_id is not None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Previews have no uptime check.")
    _save_uptime(db, app, body.minutes, app_id=app.id)
    return schedule_board.board(db)


@router.put("/uptime/servers/{server_id}", response_model=ScheduleBoard)
def save_server_uptime(
    server_id: int, body: ScheduleIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> Any:
    server = db.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "server not found")
    if server.is_local:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "Uptime doesn't watch the box SecFlash runs on."
        )
    _save_uptime(db, server, body.minutes)
    return schedule_board.board(db)


@router.put("/{key}", response_model=ScheduleBoard)
def save_schedule(
    key: str, body: ScheduleIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> Any:
    try:
        old, new = schedules.save(db, key, body.minutes)
    except schedules.ManualOnly as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except schedules.UnknownTimer as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except schedules.ScheduleInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if old != new:
        label = schedules.TIMERS[key].label
        log_event(db, "settings_changed", _changed(label, old, new), actor="user")
    db.commit()
    return schedule_board.board(db)
