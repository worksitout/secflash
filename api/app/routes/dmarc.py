"""DMARC reports: what the stored reports show (any signed-in person who can open the app), and
the report mailbox (admins only, from the dashboard; there is no MCP tool for any of it): read,
save, remove, and Test the connection, which queues a job and is read back from the mailbox. The
password is never sent back.
Uses: app.services.dmarc, app.routes.apps (get_app), app.services.events. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.routes.apps import get_app
from app.schemas.dmarc import DmarcMailboxIn, DmarcMailboxOut, DmarcOut
from app.services import dmarc
from app.services.events import log_event

router = APIRouter(prefix="/api/apps", tags=["dmarc"])


@router.get("/{app_id}/dmarc", response_model=DmarcOut)
def read_dmarc(
    app_id: int,
    days: int = Query(default=30),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    if days not in dmarc.RANGES:
        raise HTTPException(422, "days is 7, 30 or 90")
    return dmarc.results(db, get_app(db, app_id), days)


@router.get("/{app_id}/dmarc/mailbox", response_model=DmarcMailboxOut | None)
def read_mailbox(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any] | None:
    return dmarc.shown(dmarc.row_for(db, get_app(db, app_id).id))


@router.put("/{app_id}/dmarc/mailbox", response_model=DmarcMailboxOut)
def save_mailbox(
    app_id: int,
    body: DmarcMailboxIn,
    db: Session = Depends(get_db),
    _: User = Depends(admin_user),
) -> dict[str, Any] | None:
    app = get_app(db, app_id)
    try:
        row = dmarc.store(db, app, body.model_dump())
    except dmarc.MailboxInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    log_event(
        db,
        "dmarc_mailbox_changed",
        f"{app.name}: DMARC reports mailbox saved",
        app_id=app.id,
        actor="user",
    )
    db.commit()
    return dmarc.shown(row)


@router.delete("/{app_id}/dmarc/mailbox", status_code=204)
def remove_mailbox(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> None:
    app = get_app(db, app_id)
    if dmarc.remove(db, app.id):
        log_event(
            db,
            "dmarc_mailbox_changed",
            f"{app.name}: DMARC reports mailbox removed",
            app_id=app.id,
            actor="user",
        )
    db.commit()


@router.post("/{app_id}/dmarc/mailbox/test", response_model=DmarcMailboxOut)
def test_mailbox(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any] | None:
    app = get_app(db, app_id)
    row = dmarc.row_for(db, app.id)
    if row is None or not row.password_enc:
        raise HTTPException(409, "Save the mailbox first.")
    dmarc.queue_test(db, row)
    db.commit()
    return dmarc.shown(row)
