"""Settings → Users (admins only): invite links (make one with the role the new person gets; list
the pending ones with who made them, when, when they expire and the role; revoke one; resend one,
which gives a new link and kills the old), the users with their roles (any admin promotes or
demotes; the last admin can't be made a member or removed) and removing someone (their sessions
end and their MCP tokens are revoked). Accepting an invite is in app.routes.auth.

Uses: app.routes.auth (invite_hash), app.security.sessions, app.services (events, roles, limits:
the plan's team size), app.models. Used by: app.main (web: pages/settings/UsersTab),
app.routes.manage (new_link, for the first admin's link).
"""

import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user
from app.models import Invite, McpToken, User
from app.routes.auth import invite_hash
from app.schemas.auth import InviteCreate, InviteOut, RoleUpdate, UserOut
from app.security.sessions import end_all_sessions
from app.services import limits
from app.services.actor import person_name
from app.services.events import log_event
from app.services.roles import guard_last_admin
from core.config import get_settings

router = APIRouter(prefix="/api/auth", tags=["auth"])
INVITE_DAYS = 7


class PendingInvite(BaseModel):
    id: int
    # The role the new account gets.
    is_admin: bool
    created_at: datetime
    expires_at: datetime
    # Past its expiry: Resend gives it a new link.
    expired: bool
    # Who made it ("" once their account is gone).
    created_by_email: str


def _role(is_admin: bool) -> str:
    return "admin" if is_admin else "member"


def new_link(inv: Invite) -> InviteOut:
    """Put a fresh token and expiry on the invite; the link is shown once."""
    token = secrets.token_urlsafe(32)
    inv.token_hash = invite_hash(token)
    inv.expires_at = utcnow() + timedelta(days=INVITE_DAYS)
    base = get_settings().secflash_base_url.rstrip("/")
    return InviteOut(link=f"{base}/invite/{token}", expires_at=inv.expires_at)


@router.post("/invites", response_model=InviteOut)
def create_invite(
    body: InviteCreate | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
) -> InviteOut:
    """An invite link for one person; the role they get is picked here (Member by default)."""
    is_admin = bool(body and body.is_admin)
    limits.check_person(db)
    inv = Invite(token_hash="", created_by=user.id, expires_at=utcnow(), is_admin=is_admin)
    out = new_link(inv)
    db.add(inv)
    log_event(
        db,
        "invite_created",
        f"Invite link ({_role(is_admin)}) created by {person_name(user)}",
        actor="user",
    )
    db.commit()
    return out


@router.get("/invites", response_model=list[PendingInvite])
def pending_invites(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> list[PendingInvite]:
    """Links not used yet, newest first; expired ones too (until the daily cleanup removes them
    30 days on), so they can be sent again."""
    now = utcnow()
    rows = db.execute(
        select(Invite, User.email)
        .outerjoin(User, User.id == Invite.created_by)
        .where(Invite.used_at.is_(None))
        .order_by(Invite.id.desc())
    ).all()
    return [
        PendingInvite(
            id=inv.id,
            is_admin=inv.is_admin,
            created_at=inv.created_at,
            expires_at=inv.expires_at,
            expired=inv.expires_at <= now,
            created_by_email=email or "",
        )
        for inv, email in rows
    ]


def _pending(db: Session, invite_id: int) -> Invite:
    inv = db.get(Invite, invite_id, with_for_update=True)
    if inv is None or inv.used_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such pending invite")
    return inv


@router.delete("/invites/{invite_id}", status_code=204)
def revoke_invite(
    invite_id: int, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> None:
    """The link stops working at once."""
    inv = _pending(db, invite_id)
    db.delete(inv)
    log_event(db, "invite_revoked", f"Invite link revoked by {person_name(me)}", actor="user")
    db.commit()


@router.post("/invites/{invite_id}/resend", response_model=InviteOut)
def resend_invite(
    invite_id: int, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> InviteOut:
    """A new link for the same invite (also for an expired one); the old link dies."""
    inv = _pending(db, invite_id)
    if inv.expires_at <= utcnow():
        limits.check_person(db)  # an expired link gave its place up
    out = new_link(inv)
    log_event(
        db,
        "invite_created",
        f"Invite link ({_role(inv.is_admin)}) made again by {person_name(me)}; the old link "
        "stopped",
        actor="user",
    )
    db.commit()
    return out


@router.get("/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.id)))


@router.patch("/users/{user_id}", response_model=UserOut)
def set_role(
    user_id: int, body: RoleUpdate, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> User:
    """Make a member an admin, or an admin a member. Any admin may do either; the last admin
    can't be made a member."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    if target.is_admin == body.is_admin:
        return target
    if not body.is_admin:
        guard_last_admin(db, target, "made a member")
    target.is_admin = body.is_admin
    role = "an admin" if body.is_admin else "a member"
    log_event(
        db,
        "user_role_changed",
        f"{person_name(target)} made {role} by {person_name(me)}",
        actor="user",
    )
    db.commit()
    return target


@router.delete("/users/{user_id}", status_code=204)
def remove_user(
    user_id: int, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> None:
    if user_id == me.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "you can't remove yourself")
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    guard_last_admin(db, target, "removed")
    end_all_sessions(db, user_id)
    # Their MCP tokens stop at once (a token never outlives its person).
    db.execute(
        update(McpToken)
        .where(McpToken.created_by == user_id, McpToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    db.delete(target)
    log_event(
        db, "user_removed", f"{person_name(target)} removed by {person_name(me)}", actor="user"
    )
    db.commit()
