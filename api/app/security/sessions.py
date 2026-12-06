"""Login sessions: random tokens in a Secure, HTTP-only, SameSite=Strict cookie, stored hashed.

A session starts with mfa_passed=False after the password and is upgraded after the
two-factor code. Only full sessions reach the rest of the API. Each remembers the browser it was
made in and when and from where it was last used, for the session list (touched at most once a
minute, so a busy page doesn't write on every request).
Uses: app.models, core.config. Used by: app.routes (auth, account, sessions, users), app.deps.
"""

import hashlib
import secrets
from datetime import timedelta

from fastapi import Request, Response
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import User, UserSession
from core.config import get_settings

COOKIE = "secflash_session"
PENDING_MINUTES = 10
TOUCH_EVERY = timedelta(minutes=1)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "")[:512]


def create_session(
    db: Session,
    user: User,
    *,
    mfa_passed: bool,
    ip: str,
    user_agent: str = "",
    method: str = "password",
) -> str:
    """A new session; `method` is how the first step was passed ("password" or "oidc")."""
    token = secrets.token_urlsafe(32)
    life = (
        timedelta(days=get_settings().session_days)
        if mfa_passed
        else timedelta(minutes=PENDING_MINUTES)
    )
    db.add(
        UserSession(
            token_hash=_hash(token),
            user_id=user.id,
            mfa_passed=mfa_passed,
            expires_at=utcnow() + life,
            ip=ip,
            user_agent=user_agent,
            last_seen_at=utcnow(),
            login_method=method,
        )
    )
    db.flush()
    return token


def find_session(db: Session, token: str | None) -> UserSession | None:
    if not token:
        return None
    row = db.scalar(select(UserSession).where(UserSession.token_hash == _hash(token)))
    if row is None or row.expires_at < utcnow():
        return None
    return row


def touch(db: Session, sess: UserSession, ip: str) -> None:
    """Note that the session was just used, and from where (committed on its own, at most once
    a minute, so reads that never commit still count)."""
    now = utcnow()
    if sess.last_seen_at is not None and now - sess.last_seen_at < TOUCH_EVERY and sess.ip == ip:
        return
    db.execute(update(UserSession).where(UserSession.id == sess.id).values(last_seen_at=now, ip=ip))
    db.commit()


def end_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == _hash(token)))


def end_all_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))


def end_other_sessions(db: Session, user_id: int, keep_id: int) -> int:
    """Log the person out everywhere but this session. Returns how many sessions ended."""
    gone = db.execute(
        delete(UserSession).where(UserSession.user_id == user_id, UserSession.id != keep_id)
    )
    return int(getattr(gone, "rowcount", 0) or 0)


def set_cookie(response: Response, token: str, *, mfa_passed: bool) -> None:
    s = get_settings()
    max_age = s.session_days * 86400 if mfa_passed else PENDING_MINUTES * 60
    response.set_cookie(
        COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        secure=s.cookie_secure,
        samesite="strict",
        path="/api",
    )


def clear_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/api")
