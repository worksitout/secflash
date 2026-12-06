"""The management API: how the hosting service runs one customer's box (docs/hosted-box.md). Make
the first admin's invite link, read and set the plan's limits, suspend and resume, health and
version. Only in the hosted version (app.main answers 404 otherwise), only with the box's token
(app.security.manage_token), at /manage and not /api, so the dashboard's address never routes to
it. Every call is written to Logs, never with the token; health and version reads once an hour.

Uses: app.security.manage_token, app.services (limits, suspension, events), app.routes (users:
the invite link, limits: the answer's shape), app.models. Used by: app.main.
"""

from datetime import datetime, timedelta
from importlib import metadata

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.models import Event, Invite, Job, User
from app.routes.limits import LimitsOut, limits_out
from app.routes.users import new_link
from app.schemas.auth import InviteOut
from app.security.manage_token import EVENT, manage_caller
from app.services import limits, suspension
from app.services.events import log_event

PREFIX = "/manage"
API_VERSION = 1
QUIET_FOR = timedelta(hours=1)
router = APIRouter(prefix=f"{PREFIX}/v{API_VERSION}", include_in_schema=False)


class Health(BaseModel):
    status: str
    suspended: bool
    # False until the first admin's invite link was used.
    has_admin: bool
    jobs_queued: int
    jobs_running: int


class Version(BaseModel):
    version: str
    manage_api: int


class SuspendIn(BaseModel):
    """Why, for the hosting service's own record. Never shown to the customer."""

    reason: str = Field(default="", max_length=suspension.REASON_CAP)


class Suspended(BaseModel):
    suspended: bool
    at: datetime | None = None
    reason: str = ""


def _log(db: Session, ip: str, message: str, *, quiet: bool = False) -> None:
    """One Logs row per call. quiet: a read the hosting service repeats all day is written once
    an hour, so it doesn't bury the customer's own log."""
    text = f"Management API: {message}"
    if quiet:
        recent = select(Event.id).where(
            Event.kind == EVENT, Event.message == text, Event.at >= utcnow() - QUIET_FOR
        )
        if db.scalar(recent.limit(1)) is not None:
            return
    log_event(db, EVENT, text, data={"ip": ip})


def _has_admin(db: Session) -> bool:
    return db.scalar(select(User.id).where(User.is_admin.is_(True)).limit(1)) is not None


def _suspended(db: Session) -> Suspended:
    found = suspension.state(db)
    if found is None:
        return Suspended(suspended=False)
    try:
        at = datetime.fromisoformat(str(found.get("at")))
    except ValueError:
        at = None
    return Suspended(suspended=True, at=at, reason=str(found.get("reason") or ""))


@router.get("/health", response_model=Health)
def health(db: Session = Depends(get_db), ip: str = Depends(manage_caller)) -> Health:
    counts = dict(
        db.execute(
            select(Job.status, func.count())
            .where(Job.status.in_(("queued", "running")))
            .group_by(Job.status)
        ).all()
    )
    _log(db, ip, "health read", quiet=True)
    db.commit()
    return Health(
        status="ok",
        suspended=suspension.is_suspended(db),
        has_admin=_has_admin(db),
        jobs_queued=int(counts.get("queued", 0)),
        jobs_running=int(counts.get("running", 0)),
    )


@router.get("/version", response_model=Version)
def version(db: Session = Depends(get_db), ip: str = Depends(manage_caller)) -> Version:
    try:
        installed = metadata.version("secflash")
    except metadata.PackageNotFoundError:
        installed = "unknown"
    _log(db, ip, "version read", quiet=True)
    db.commit()
    return Version(version=installed, manage_api=API_VERSION)


@router.post("/first-admin", response_model=InviteOut)
def first_admin(db: Session = Depends(get_db), ip: str = Depends(manage_caller)) -> InviteOut:
    """An invite link that makes the first admin: the customer opens it and picks their own
    password and two-factor, which the hosting service never sees. Works until someone has an
    account; asking again gives a new link and the old one stops."""
    # The lock first-run setup takes, so two calls can't both leave a working link.
    db.execute(select(func.pg_advisory_xact_lock(0x5EC_5E70)))
    if db.scalar(select(User.id).limit(1)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this install already has an account")
    db.execute(delete(Invite))
    inv = Invite(token_hash="", created_by=None, expires_at=utcnow(), is_admin=True)
    out = new_link(inv)
    db.add(inv)
    _log(db, ip, "first admin's invite link made")
    db.commit()
    return out


@router.get("/limits", response_model=LimitsOut)
def read_limits(db: Session = Depends(get_db), ip: str = Depends(manage_caller)) -> LimitsOut:
    _log(db, ip, "limits read")
    db.commit()
    return limits_out(db)


@router.put("/limits", response_model=LimitsOut)
def set_limits(
    body: limits.Limits, db: Session = Depends(get_db), ip: str = Depends(manage_caller)
) -> LimitsOut:
    """Replaces every limit: a field left out or null means no limit (for attack_checks: the
    install's default)."""
    limits.put(db, body)
    _log(db, ip, f"limits set to {body.model_dump_json(exclude_none=True)}")
    db.commit()
    return limits_out(db)


@router.post("/suspend", response_model=Suspended)
def suspend(
    body: SuspendIn | None = None,
    db: Session = Depends(get_db),
    ip: str = Depends(manage_caller),
) -> Suspended:
    suspension.suspend(db, body.reason if body else "")
    _log(db, ip, "install suspended")
    db.commit()
    return _suspended(db)


@router.post("/resume", response_model=Suspended)
def resume(db: Session = Depends(get_db), ip: str = Depends(manage_caller)) -> Suspended:
    suspension.resume(db)
    _log(db, ip, "install resumed")
    db.commit()
    return _suspended(db)
