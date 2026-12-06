"""An app's two test accounts for the logged-in visit: read what is set, save one, remove one.
Admins only, from the dashboard: there is no MCP tool for any of it. A secret that was saved is
never sent back.
Uses: app.services.test_accounts, app.routes.apps (get_app). Used by: app.main.
"""

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.routes.apps import get_app
from app.schemas.test_accounts import TestAccountIn, TestAccountsOut
from app.services import test_accounts
from app.services.events import log_event

router = APIRouter(prefix="/api/apps", tags=["test_accounts"])
Slot = Literal["a", "b"]


@router.get("/{app_id}/test-accounts", response_model=TestAccountsOut)
def read_test_accounts(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any]:
    return test_accounts.both(db, get_app(db, app_id).id)


@router.put("/{app_id}/test-accounts/{slot}", response_model=TestAccountsOut)
def save_test_account(
    app_id: int,
    slot: Slot,
    body: TestAccountIn,
    db: Session = Depends(get_db),
    _: User = Depends(admin_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    try:
        test_accounts.store(db, app, slot, body.model_dump())
    except test_accounts.AccountInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    log_event(
        db,
        "test_account_changed",
        f"{app.name}: test account {slot.upper()} saved",
        app_id=app.id,
        actor="user",
    )
    db.commit()
    return test_accounts.both(db, app.id)


@router.delete("/{app_id}/test-accounts/{slot}", response_model=TestAccountsOut)
def remove_test_account(
    app_id: int, slot: Slot, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any]:
    app = get_app(db, app_id)
    if test_accounts.remove(db, app.id, slot):
        log_event(
            db,
            "test_account_changed",
            f"{app.name}: test account {slot.upper()} removed",
            app_id=app.id,
            actor="user",
        )
    db.commit()
    return test_accounts.both(db, app.id)
