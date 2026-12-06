"""Who may call the management API: whoever sends the box's own token (SECFLASH_MANAGE_TOKEN) as
a Bearer header. Compared in constant time; a session cookie is never looked at, so no browser
session can call it and there is nothing for a cross-site request to ride on. Ten wrong tokens
from one address in 15 minutes lock that address out (kept in login_attempts, as the MCP client
registrations are, so a restart doesn't reset it).

Uses: app.models.LoginAttempt, app.services.events, core.config. Used by: app.routes.manage.
"""

import hmac
from datetime import timedelta

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import client_ip
from app.models import LoginAttempt
from app.services.events import log_event
from core.config import get_settings

MIN_TOKEN = 32
MAX_REFUSED = 10
WINDOW = timedelta(minutes=15)
REFUSED_MARK = "manage-api-refused"  # not an address, so never a real account's row
EVENT = "manage_call"


def _locked(db: Session, ip: str) -> bool:
    fresh = LoginAttempt.at >= utcnow() - WINDOW
    count = db.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(LoginAttempt.email == REFUSED_MARK, LoginAttempt.ip == ip, fresh)
    )
    return (count or 0) >= MAX_REFUSED


def _token_ok(given: str) -> bool:
    expected = get_settings().secflash_manage_token
    # Always compared, so a box with no token answers as slowly as one with a wrong one.
    same = hmac.compare_digest(given.encode(), expected.encode())
    return same and len(expected) >= MIN_TOKEN


def manage_caller(
    request: Request,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> str:
    """The caller's address, once its token is right. 401 without one, 429 once locked out."""
    ip = client_ip(request)
    if _locked(db, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many wrong tokens, wait")
    scheme, _, given = authorization.partition(" ")
    if scheme.lower() != "bearer" or not _token_ok(given.strip()):
        # Saved as a success, so it never counts towards locking a login from this address.
        db.add(LoginAttempt(email=REFUSED_MARK, ip=ip, success=True))
        log_event(
            db,
            EVENT,
            "Management API call refused: wrong or missing token",
            data={"ip": ip, "path": request.url.path},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "a management token is needed",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return ip
