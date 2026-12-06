"""The weekly digest over the API. Admins (Settings → Notifications): read and save whether it is
on, the day, hour and time zone, and the channels (a change logs who made it), and "Send a test
digest now" (queued as a worker job, never sent inside the request). Everyone (Settings →
Account): read and change their own opt-in to the digest email.

Uses: app.services (digest, events). Used by: app.main.
"""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.services import digest
from app.services.events import log_event

router = APIRouter(prefix="/api/digest", tags=["alerts"])
me_router = APIRouter(prefix="/api/auth/account/digest", tags=["auth"])

Channel = Literal[
    "email", "ntfy", "telegram", "webhook", "slack", "discord", "teams", "matrix", "googlechat"
]


class DigestIn(BaseModel):
    enabled: bool = False
    # 0 is Monday, 6 is Sunday.
    day: int = Field(default=digest.DEFAULT_DAY, ge=0, le=6)
    # The whole hour it goes out, 0 to 23, in tz.
    hour: int = Field(default=digest.DEFAULT_HOUR, ge=0, le=23)
    # An IANA name (Europe/Zagreb); None: the server's time zone.
    tz: str | None = Field(default=None, max_length=64)
    # email: to each person who opted in (Settings → Account); the others: one message each.
    channels: list[Channel] = Field(default_factory=list, max_length=4)


class DigestOut(DigestIn):
    # The server's time zone, used when tz is None.
    time_zone: str
    # When the next digest goes out; None while it is off.
    next_at: datetime | None
    last_sent_at: datetime | None
    # People who opted in to the digest email.
    opted_in: int
    # Which channels can send now (email: a mail server is set up).
    ready: dict[str, bool]


class DigestTestOut(BaseModel):
    queued: bool
    # Where the test goes: the channels, and your own address for email.
    to: list[str]


class MyDigestIn(BaseModel):
    opted_in: bool


class MyDigestOut(MyDigestIn):
    # Whether an admin turned the digest on with email as a channel, and when it goes out.
    email_on: bool
    schedule: str
    email: str
    mail_ready: bool


@router.get("", response_model=DigestOut)
def read_digest(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> DigestOut:
    return DigestOut.model_validate(digest.status(db))


@router.put("", response_model=DigestOut)
def save_digest(
    body: DigestIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> DigestOut:
    try:
        cfg, changed = digest.save_config(db, body.model_dump())
    except digest.DigestInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if changed:
        log_event(db, "settings_changed", f"Weekly digest changed: {cfg.describe()}", actor="user")
    db.commit()
    return DigestOut.model_validate(digest.status(db))


@router.post("/test", response_model=DigestTestOut, status_code=202)
def send_test_digest(
    db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> DigestTestOut:
    """A test digest through the saved channels (email to you only), queued for the worker."""
    cfg = digest.get_config(db)
    ready = digest.channel_ready(db)
    to = [me.email if ch == "email" else ch for ch in cfg.channels if ready.get(ch)]
    if not to:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Pick a channel that is connected (Integrations) and save first.",
        )
    digest.queue_test(db, me)
    db.commit()
    return DigestTestOut(queued=True, to=to)


def _mine(db: Session, me: User) -> MyDigestOut:
    cfg = digest.get_config(db)
    return MyDigestOut(
        opted_in=digest.opted_in(db, me.id),
        email_on=cfg.enabled and "email" in cfg.channels,
        schedule=cfg.describe() if cfg.enabled else "off",
        email=me.email,
        mail_ready=digest.mail_ready(db),
    )


@me_router.get("", response_model=MyDigestOut)
def read_my_digest(db: Session = Depends(get_db), me: User = Depends(current_user)) -> MyDigestOut:
    return _mine(db, me)


@me_router.put("", response_model=MyDigestOut)
def save_my_digest(
    body: MyDigestIn, db: Session = Depends(get_db), me: User = Depends(current_user)
) -> MyDigestOut:
    if body.opted_in != digest.opted_in(db, me.id):
        digest.set_opt_in(db, me.id, body.opted_in)
        word = "in to" if body.opted_in else "out of"
        log_event(db, "settings_changed", f"Opted {word} the weekly digest email", actor="user")
    db.commit()
    return _mine(db, me)
