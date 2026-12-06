"""Alert follow-ups over the API. Admins (the switches at the top of the Alerts page, and Settings
→ Notifications): read and save the timed test alert (on/off, how often) and what happens to an
alert nobody dealt with (send a critical one again after N hours, an optional second channel,
remind about an open issue every N days, off by default); a change logs who made it. None of
this is on MCP.

Uses: app.services (alert_tests, alert_followup, events).
Used by: app.main.
"""

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user
from app.models import User
from app.services import alert_followup, alert_tests
from app.services.events import log_event

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

Channel = Literal[
    "email",
    "ntfy",
    "telegram",
    "webhook",
    "slack",
    "discord",
    "teams",
    "matrix",
    "googlechat",
    "pagerduty",
]


class AlertTestLast(BaseModel):
    id: int
    at: datetime
    # The channels it failed on; empty when it went out everywhere (or is still being sent).
    failed: list[str]


class AlertTestOut(BaseModel):
    enabled: bool
    days: int
    day_choices: list[int]
    # The connected channels a test goes to. Empty: no test is sent, nothing to show.
    channels: list[str]
    next_at: datetime | None
    last: AlertTestLast | None


class FollowUpOut(BaseModel):
    # Hours before an unopened critical alert is sent again; 0: never.
    repeat_hours: int
    repeat_channel: Channel | None
    # Days before an open critical issue gets a reminder; 0: never (the default).
    reminder_days: int
    repeat_choices: list[int]
    repeat_max: int
    reminder_choices: list[int]
    reminder_max: int
    last_repeat_at: datetime | None
    last_reminder_at: datetime | None


class ChainOut(BaseModel):
    test: AlertTestOut
    follow_up: FollowUpOut


class ChainIn(BaseModel):
    test_enabled: bool = False
    test_days: int = alert_tests.DEFAULT_DAYS
    repeat_hours: int = alert_followup.DEFAULT_REPEAT_HOURS
    repeat_channel: Channel | None = None
    reminder_days: int = alert_followup.DEFAULT_REMINDER_DAYS


def _chain(db: Session) -> dict[str, Any]:
    return {"test": alert_tests.status(db, utcnow()), "follow_up": alert_followup.status(db)}


@router.get("/chain", response_model=ChainOut)
def read_chain(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> Any:
    return _chain(db)


@router.put("/chain", response_model=ChainOut)
def save_chain(body: ChainIn, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> Any:
    try:
        timer, timer_changed = alert_tests.save_config(
            db, {"enabled": body.test_enabled, "days": body.test_days}
        )
        follow, follow_changed = alert_followup.save_config(
            db, body.model_dump(include={"repeat_hours", "repeat_channel", "reminder_days"})
        )
    except (alert_tests.TimerInvalid, alert_followup.FollowUpInvalid) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if timer_changed:
        text = f"Test alert timer changed: {timer.describe()}"
        log_event(db, "settings_changed", text, actor="user")
    if follow_changed:
        log_event(
            db, "settings_changed", f"Alert follow-ups changed: {follow.describe()}", actor="user"
        )
    db.commit()
    return _chain(db)
