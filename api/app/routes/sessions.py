"""Your login sessions (Settings → Account → Sessions): where you are logged in (browser and OS from
the User-Agent, the address it was last used from, when), this one marked; log one out, or every
other one. An admin can also log someone else out everywhere (Settings → Users).

Sessions started through the sign-in provider say so ("via Google").
Uses: app.security (sessions, user_agents), app.services (events, roles, oidc), app.models.
Used by: app.main (web: pages/settings/SessionsCard, UsersTab).
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user, current_session, current_user
from app.models import User, UserSession
from app.security.sessions import end_all_sessions, end_other_sessions
from app.security.user_agents import describe
from app.services import oidc
from app.services.actor import person_name
from app.services.events import log_event

router = APIRouter(prefix="/api/auth", tags=["auth"])


class SessionOut(BaseModel):
    id: int
    browser: str
    os: str
    ip: str
    created_at: datetime
    last_seen_at: datetime | None
    expires_at: datetime
    # The session this request came from.
    current: bool
    # How the login started: "" for the password, else the provider's name ("via Google").
    via: str = ""


class Ended(BaseModel):
    ended: int


@router.get("/sessions", response_model=list[SessionOut])
def my_sessions(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    sess: UserSession = Depends(current_session),
) -> list[SessionOut]:
    """Your logged-in sessions, the one in use first, then the most recently used."""
    rows = db.scalars(
        select(UserSession).where(
            UserSession.user_id == user.id,
            UserSession.mfa_passed.is_(True),
            UserSession.expires_at > utcnow(),
        )
    )
    out = []
    name = ""
    if (cfg := oidc.load_config(db)) is not None:
        name = cfg.name
    for r in rows:
        browser, os_name = describe(r.user_agent or "")
        out.append(
            SessionOut(
                id=r.id,
                browser=browser,
                os=os_name,
                ip=r.ip,
                created_at=r.created_at,
                last_seen_at=r.last_seen_at,
                expires_at=r.expires_at,
                current=r.id == sess.id,
                via=(name or "your provider") if r.login_method == "oidc" else "",
            )
        )
    return sorted(
        out,
        key=lambda s: (not s.current, -(s.last_seen_at or s.created_at).timestamp()),
    )


@router.delete("/sessions/{session_id}", status_code=204)
def end_one(
    session_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    sess: UserSession = Depends(current_session),
) -> None:
    """Log out one of your other sessions (this one: use Log out)."""
    if session_id == sess.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "this is the session you are using: log out"
        )
    gone = db.execute(
        delete(UserSession).where(UserSession.id == session_id, UserSession.user_id == user.id)
    )
    if not getattr(gone, "rowcount", 0):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such session")
    log_event(db, "session_ended", f"{person_name(user)} logged out a session", actor="user")
    db.commit()


@router.post("/sessions/end-others", response_model=Ended)
def end_others(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    sess: UserSession = Depends(current_session),
) -> Ended:
    ended = end_other_sessions(db, user.id, sess.id)
    log_event(
        db,
        "session_ended",
        f"{person_name(user)} logged out {ended} other session(s)",
        actor="user",
    )
    db.commit()
    return Ended(ended=ended)


@router.delete("/users/{user_id}/sessions", response_model=Ended)
def end_user_sessions(
    user_id: int, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> Ended:
    """An admin logs someone out everywhere (their MCP tokens keep working: revoke those on the
    MCP page)."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    if target.id == me.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "use Log out other sessions for your own account"
        )
    ended = int(
        db.scalar(
            select(func.count()).select_from(UserSession).where(UserSession.user_id == target.id)
        )
        or 0
    )
    end_all_sessions(db, target.id)
    log_event(
        db,
        "session_ended",
        f"{person_name(me)} logged {person_name(target)} out everywhere ({ended} session(s))",
        actor="user",
    )
    db.commit()
    return Ended(ended=ended)
