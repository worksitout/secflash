"""Settings: keys and addresses for Integrations and which alerts are on (BYOK; secrets are
stored encrypted and never sent back).

Reading shows plain values and, for secrets, only whether they are set. Admins only.
GET/PUT /api/settings/retention: how long raw scan data is kept (Settings → General), what that
covers per table, and the last cleanup the worker did.
POST /api/settings/secrets/{key}/reveal shows one saved key to an admin who gives a current
authenticator code (rate-limited, never a code used before); the activity log names the key and
who saw it, never the value.
Uses: app.services.settings, app.services.retention, app.security.step_up. Used by: app.main.
"""

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.security.step_up import code_ok, locked_user, refuse
from app.services import retention
from app.services.actor import person_name
from app.services.events import log_event
from app.services.settings import (
    PLAIN_KEYS,
    SECRET_KEYS,
    SettingInvalid,
    clean_values,
    get_setting,
    is_set,
    moved_host_tokens,
    set_setting,
)

router = APIRouter(prefix="/api/settings", tags=["settings"])


class RevealIn(BaseModel):
    """A current code from the admin's authenticator app."""

    code: str = Field(min_length=1, max_length=16)


class RevealOut(BaseModel):
    value: str


Days = Literal[30, 90, 180, 365] | None


class RetentionRule(BaseModel):
    table: str
    label: str
    what: str


class LastCleanup(BaseModel):
    at: datetime
    # The window it used (None: forever).
    days: int | None
    # Rows removed or trimmed per table; empty when there was nothing to remove.
    removed: dict[str, int]


class RetentionOut(BaseModel):
    # None: forever (the database keeps growing).
    days: Days
    # The longest window the plan allows (None: any). Longer options can't be picked.
    max_days: int | None
    default: int
    raw: list[RetentionRule]
    kept: list[str]
    fixed: list[str]
    last_cleanup: LastCleanup | None


class RetentionIn(BaseModel):
    days: Days


def _retention(db: Session) -> RetentionOut:
    last = retention.last_cleanup(db)
    return RetentionOut(
        days=retention.get_days(db),  # type: ignore[arg-type]
        max_days=retention.max_days(db),
        default=retention.DEFAULT,
        raw=[RetentionRule(table=r.table, label=r.label, what=r.what) for r in retention.RAW],
        kept=list(retention.KEPT),
        fixed=list(retention.FIXED),
        last_cleanup=_last(last),
    )


def _last(found: dict[str, Any] | None) -> LastCleanup | None:
    try:
        return LastCleanup.model_validate(found) if found else None
    except ValidationError:
        return None  # an unreadable record shows as "not yet"


@router.get("/retention", response_model=RetentionOut)
def read_retention(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> RetentionOut:
    return _retention(db)


@router.put("/retention", response_model=RetentionOut)
def update_retention(
    body: RetentionIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> RetentionOut:
    """Takes effect at the worker's next daily cleanup."""
    retention.set_days(db, body.days)
    keep = "forever" if body.days is None else f"{body.days} days"
    log_event(db, "settings_changed", f"Raw scan data is now kept {keep}", actor="user")
    db.commit()
    return _retention(db)


@router.get("")
def read_settings(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, Any]:
    return {
        "values": {k: get_setting(db, k) for k in sorted(PLAIN_KEYS)},
        "secrets_set": {k: is_set(db, k) for k in sorted(SECRET_KEYS)},
    }


@router.put("")
def update_settings(
    body: dict[str, str], db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> dict[str, Any]:
    try:
        values = clean_values(body, user.password_hash)
    except SettingInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    forgotten = moved_host_tokens(db, values)
    for k, v in values.items():
        set_setting(db, k, v)
    for k in forgotten:
        set_setting(db, k, "")
    changed = ", ".join(sorted({*body, *forgotten}))
    log_event(db, "settings_changed", f"Settings changed: {changed}", actor="user")
    db.commit()
    return read_settings(db, user)


@router.post("/secrets/{key}/reveal", response_model=RevealOut)
def reveal_secret(
    key: str,
    body: RevealIn,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(admin_user),
) -> RevealOut:
    """Show one saved key (Integrations → Show). Only the write-only keys in SECRET_KEYS; a wrong
    or reused code counts toward the login lockout. The value is never logged."""
    if key not in SECRET_KEYS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such key")
    if not is_set(db, key):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "this key isn't saved")
    user, ip = locked_user(db, current, request)
    if not code_ok(user, body.code):
        raise refuse(db, user, ip, "show key", "that authenticator code is wrong")
    value = get_setting(db, key)
    log_event(
        db,
        "key_shown",
        f"Saved key {key} shown to {person_name(user)}",
        actor="user",
        user=user,
        data={"key": key},
    )
    db.commit()
    return RevealOut(value=value)
