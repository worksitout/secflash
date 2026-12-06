"""Pinned apps: a person pins an app to the top of their own app lists (Home and Apps), and
unpins it. Any logged-in user, for themselves only; nothing changes for anyone else, and it is
not offered over MCP. An archived app can be pinned (it leads the Archived view); an app in
Trash can't, and its pin is left out until it is restored.

Uses: app.models (AppPin), app.routes.apps (get_app), app.visibility. Used by: app.main.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import INCLUDE_ARCHIVED, get_db
from app.deps import current_user
from app.models import AppPin, User
from app.routes.apps import get_app

router = APIRouter(prefix="/api/pins", tags=["apps"])


class PinsOut(BaseModel):
    app_ids: list[int]


def _mine(db: Session, user: User) -> PinsOut:
    """The caller's pinned apps, oldest pin first. app.visibility leaves out apps in Trash."""
    db.info[INCLUDE_ARCHIVED] = True
    q = select(AppPin.app_id).where(AppPin.user_id == user.id).order_by(AppPin.created_at)
    return PinsOut(app_ids=list(db.scalars(q)))


@router.get("", response_model=PinsOut)
def list_pins(db: Session = Depends(get_db), user: User = Depends(current_user)) -> PinsOut:
    return _mine(db, user)


@router.put("/apps/{app_id}", response_model=PinsOut)
def pin_app(
    app_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> PinsOut:
    """Pin the app for the caller; pinning it twice changes nothing. 404 for one in Trash."""
    app = get_app(db, app_id)
    if db.get(AppPin, (user.id, app.id)) is None:
        db.add(AppPin(user_id=user.id, app_id=app.id))
        db.commit()
    return _mine(db, user)


@router.delete("/apps/{app_id}", response_model=PinsOut)
def unpin_app(
    app_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> PinsOut:
    """Unpin for the caller. No 404: a pin can be taken off an app that has gone to Trash."""
    pin = db.get(AppPin, (user.id, app_id), execution_options={"include_trashed": True})
    if pin is not None:
        db.delete(pin)
        db.commit()
    return _mine(db, user)
