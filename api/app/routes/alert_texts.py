"""Alerts → Message text: every alert message with its default and current title and message, the
placeholders it can use (with sample values) and a preview. Anyone signed in reads; admins save
one, reset one to its default or reset them all. Each change goes to Activity under the admin's
user id. Not on MCP.
Uses: app.services (alert_texts, events). Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.services import alert_texts
from app.services.events import log_event

router = APIRouter(prefix="/api/alerts/texts", tags=["alerts"])


class TextPlaceholder(BaseModel):
    name: str
    sample: str


class AlertTextOut(BaseModel):
    id: str
    kind: str
    variant: str
    name: str
    title: str
    message: str
    default_title: str
    default_message: str
    placeholders: list[TextPlaceholder]
    required: list[str]
    preview_title: str
    preview_message: str
    custom: bool


class AlertTextGroup(BaseModel):
    id: str
    label: str
    messages: list[AlertTextOut]


class AlertTextsOut(BaseModel):
    title_max: int
    message_max: int
    groups: list[AlertTextGroup]


class AlertTextIn(BaseModel):
    # Generous caps on the request; the service says in words when a text is too long.
    title: str = Field(max_length=2000)
    message: str = Field(default="", max_length=10000)


def _entry(text_id: str) -> alert_texts.Entry:
    entry = alert_texts.BY_ID.get(text_id)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such alert message")
    return entry


@router.get("", response_model=AlertTextsOut)
def read_texts(db: Session = Depends(get_db), _: User = Depends(current_user)) -> dict[str, Any]:
    return alert_texts.overview(db)


@router.put("/{text_id}", response_model=AlertTextsOut)
def save_text(
    text_id: str,
    body: AlertTextIn,
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
) -> dict[str, Any]:
    entry = _entry(text_id)
    try:
        changed = alert_texts.save(db, text_id, body.title, body.message)
    except alert_texts.TextInvalid as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    if changed:
        log_event(
            db,
            "settings_changed",
            f"Alert message text changed: {entry.name}",
            actor="user",
            user=user,
            data={"alert_text": text_id},
        )
    db.commit()
    return alert_texts.overview(db)


@router.post("/reset", response_model=AlertTextsOut)
def reset_all_texts(
    db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> dict[str, Any]:
    count = alert_texts.reset_all(db)
    if count:
        log_event(
            db,
            "settings_changed",
            f"Alert message texts reset to the defaults ({count} changed)",
            actor="user",
            user=user,
            data={"alert_texts_reset": count},
        )
    db.commit()
    return alert_texts.overview(db)


@router.post("/{text_id}/reset", response_model=AlertTextsOut)
def reset_text(
    text_id: str, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> dict[str, Any]:
    entry = _entry(text_id)
    if alert_texts.reset(db, text_id):
        log_event(
            db,
            "settings_changed",
            f"Alert message text reset to the default: {entry.name}",
            actor="user",
            user=user,
            data={"alert_text": text_id},
        )
    db.commit()
    return alert_texts.overview(db)
