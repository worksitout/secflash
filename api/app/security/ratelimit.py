"""Login limits: 5 failed tries in 15 minutes locks that account and that IP for 15 minutes.

Kept in Postgres (login_attempts) so a restart doesn't reset it. Two-factor failures count, and
so do failed sign-ins through the provider (by address; no email is known before it is linked).
The open MCP client registration and the start of a browser sign-in for the secflash command or
the VS Code add-on (no login at all) are limited per address in the same table.
Uses: app.models (LoginAttempt, User), app.services (actor, events).
Used by: app.routes (auth, account, oidc), app.services (mcp_oauth, device_login).
"""

from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import LoginAttempt, User
from app.services.actor import person_name
from app.services.events import log_event

MAX_FAILS = 5
WINDOW = timedelta(minutes=15)
# One address can't fill the client table (mcp_oauth.MAX_CLIENTS) before old rows are pruned.
MAX_REGISTRATIONS = 20
REGISTRATION_WINDOW = timedelta(days=1)
REGISTRATION_MARK = "mcp-client-registration"  # not an address, so never a real account's row
# Browser sign-ins started from one address (each makes a row and a code someone may type).
MAX_DEVICE_STARTS = 10
DEVICE_START_WINDOW = timedelta(minutes=15)
DEVICE_START_MARK = "device-sign-in"  # not an address either


def is_locked(db: Session, email: str, ip: str) -> bool:
    since = utcnow() - WINDOW
    email = email.lower()
    for cond in (LoginAttempt.email == email, LoginAttempt.ip == ip):
        fails = db.scalar(
            select(func.count())
            .select_from(LoginAttempt)
            .where(cond, LoginAttempt.success.is_(False), LoginAttempt.at >= since)
        )
        if (fails or 0) >= MAX_FAILS:
            return True
    return False


def _for_whom(db: Session, email: str) -> str:
    """Whose account the failed try was at, by name: the log never stores an email."""
    if not email:
        return ""
    user = db.scalar(select(User).where(User.email == email.lower()))
    return f" for {person_name(user)}" if user else " for an email with no account"


def record_attempt(
    db: Session, email: str, ip: str, success: bool, stage: str = "password"
) -> None:
    db.add(LoginAttempt(email=email.lower(), ip=ip, success=success))
    if not success:
        log_event(
            db,
            "login_failed",
            f"Failed login ({stage})" + _for_whom(db, email),
            actor="user",
            data={"ip": ip, "stage": stage},
        )
    db.flush()


def registrations_locked(db: Session, ip: str) -> bool:
    fresh = LoginAttempt.at >= utcnow() - REGISTRATION_WINDOW
    tried = select(func.count()).select_from(LoginAttempt)
    count = db.scalar(
        tried.where(LoginAttempt.email == REGISTRATION_MARK, LoginAttempt.ip == ip, fresh)
    )
    return (count or 0) >= MAX_REGISTRATIONS


def record_registration(db: Session, ip: str) -> None:
    """Saved as a success, so it never counts towards locking a login from this address."""
    db.add(LoginAttempt(email=REGISTRATION_MARK, ip=ip, success=True))
    db.flush()


def _marked(db: Session, mark: str, ip: str, window: timedelta) -> int:
    fresh = LoginAttempt.at >= utcnow() - window
    tried = select(func.count()).select_from(LoginAttempt)
    return db.scalar(tried.where(LoginAttempt.email == mark, LoginAttempt.ip == ip, fresh)) or 0


def device_starts_locked(db: Session, ip: str) -> bool:
    return _marked(db, DEVICE_START_MARK, ip, DEVICE_START_WINDOW) >= MAX_DEVICE_STARTS


def record_device_start(db: Session, ip: str) -> None:
    """Saved as a success, like a registration: it never locks a login from this address."""
    db.add(LoginAttempt(email=DEVICE_START_MARK, ip=ip, success=True))
    db.flush()


def prune(db: Session) -> None:
    db.execute(delete(LoginAttempt).where(LoginAttempt.at < utcnow() - timedelta(days=30)))
