"""FastAPI dependencies: database session, client IP, the logged-in user, admin check.

current_user also records the person on the database session (app.services.actor), so events
and scans name who did them, and notes when and from where the login session was last used.
admin_user (alias require_admin) refuses members with 403.
Uses: app.db, app.security.sessions, app.services.actor. Used by: every route module.
"""

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User, UserSession
from app.security.sessions import COOKIE, find_session, touch
from app.services.actor import person_name, set_actor


def client_ip(request: Request) -> str:
    # uvicorn runs with --proxy-headers behind Caddy, so this is the real client.
    return request.client.host if request.client else "unknown"


def current_session(
    db: Session = Depends(get_db),
    token: str | None = Cookie(default=None, alias=COOKIE),
) -> UserSession:
    sess = find_session(db, token)
    if sess is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    return sess


def current_user(
    request: Request,
    db: Session = Depends(get_db),
    sess: UserSession = Depends(current_session),
) -> User:
    if not sess.mfa_passed:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "two-factor code needed")
    user = db.get(User, sess.user_id)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    touch(db, sess, client_ip(request))
    set_actor(db, user.id, person_name(user), user.is_admin)
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admins only")
    return user


require_admin = admin_user
