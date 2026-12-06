"""Settings → Trash, admin only: what was deleted and is waiting, who deleted it and when it goes
for good; Restore, and Delete forever. The 30-day delete is the daily cleanup (worker.maintenance).

Uses: app.services.trash, app.models. Used by: app.main.
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.schemas.trash import TrashItemOut
from app.services import trash
from app.services.limits import LimitReached

router = APIRouter(prefix="/api/trash", tags=["trash"])
Kind = Literal["app", "project", "report"]


@router.get("", response_model=list[TrashItemOut])
def list_trash(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> list[TrashItemOut]:
    return [TrashItemOut.model_validate(i, from_attributes=True) for i in trash.items(db)]


@router.post("/{kind}/{item_id}/restore", status_code=204)
def restore_item(
    kind: Kind, item_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> None:
    try:
        trash.restore(db, kind, item_id)
    except trash.TrashRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except LimitReached:
        db.rollback()
        raise
    db.commit()


@router.delete("/{kind}/{item_id}", status_code=204)
def delete_item(
    kind: Kind, item_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> None:
    """Delete one thing for good. This can't be undone."""
    try:
        trash.delete_forever(db, kind, item_id)
    except trash.TrashRefused as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    db.commit()
