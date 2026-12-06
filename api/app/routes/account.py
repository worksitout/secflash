"""Settings → Account self-service: change your password (the current one first; a breached one
is refused; every other session ends), change your email (your password, then a link sent to the
new address when email is set up in Integrations, or a current authenticator code when it isn't),
and move two-factor to a new phone (password and current code, then a code from the new app; the
old secret is replaced and new recovery codes are shown once). There is no way to turn two-factor
off (Agent rule 20). Every step checks the login lockout and a wrong answer counts toward it; the
email link is also capped per hour.

Uses: app.security (passwords, totp, crypto, sessions, step_up), app.routes.auth
(reject_if_breached), app.services (events, account_mail: the email goes out as a job).
Used by: app.main (web: pages/settings/AccountTab).
"""

import json
import time
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import current_session, current_user
from app.models import Event, User, UserSession
from app.routes import auth as auth_routes
from app.schemas.auth import (
    EmailChange,
    EmailChangeOut,
    EmailConfirm,
    EmailMethod,
    NameChange,
    PasswordChange,
    RecoveryCodes,
    TotpStart,
    TwoFactorMoveConfirm,
    TwoFactorMoveStart,
)
from app.security import totp
from app.security.crypto import decrypt, encrypt
from app.security.passwords import hash_password, new_recovery_codes, verify_password
from app.security.sessions import end_other_sessions
from app.security.step_up import code_ok, locked_user, refuse
from app.services.account_mail import mail_is_set_up, queue_email
from app.services.actor import person_name
from app.services.events import log_event
from core.config import get_settings

router = APIRouter(prefix="/api/auth/account", tags=["auth"])

LINK_MINUTES = 60
LINKS_PER_HOUR = 3
MOVE_SECONDS = 15 * 60


@router.put("/name", status_code=204)
def change_name(
    body: NameChange, db: Session = Depends(get_db), current: User = Depends(current_user)
) -> None:
    """What teammates see on issues you work, instead of an email address."""
    current.name = body.name.strip() or None
    db.commit()


@router.post("/password", status_code=204)
def change_password(
    body: PasswordChange,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
    sess: UserSession = Depends(current_session),
) -> None:
    user, ip = locked_user(db, current, request)
    if not verify_password(user.password_hash, body.current_password):
        raise refuse(db, user, ip, "password change", "your current password is wrong")
    auth_routes.reject_if_breached(body.new_password)
    user.password_hash = hash_password(body.new_password)
    ended = end_other_sessions(db, user.id, sess.id)
    log_event(
        db,
        "password_changed",
        f"Password changed by {person_name(user)}; {ended} other session(s) logged out",
        actor="user",
    )
    db.commit()


@router.get("/email-method", response_model=EmailMethod)
def email_method(db: Session = Depends(get_db), _: User = Depends(current_user)) -> EmailMethod:
    return EmailMethod(method="link" if mail_is_set_up(db) else "code")


def _taken(db: Session, email: str, me: int) -> bool:
    return db.scalar(select(User.id).where(User.email == email, User.id != me)) is not None


def _links_last_hour(db: Session, user_id: int) -> int:
    since = utcnow() - timedelta(hours=1)
    return int(
        db.scalar(
            select(func.count())
            .select_from(Event)
            .where(
                Event.kind == "email_change_asked",
                Event.at >= since,
                Event.data["user_id"].as_integer() == user_id,
            )
        )
        or 0
    )


def _set_email(db: Session, user: User, new: str) -> None:
    user.email = new
    log_event(db, "email_changed", f"{person_name(user)} changed their email", actor="user")


@router.post("/email", response_model=EmailChangeOut)
def change_email(
    body: EmailChange,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
) -> EmailChangeOut:
    """With email set up: send a confirmation link to the new address (it changes when the link
    is opened while logged in). Without: a current authenticator code confirms it now."""
    user, ip = locked_user(db, current, request)
    new = str(body.new_email).lower()
    if not verify_password(user.password_hash, body.password):
        raise refuse(db, user, ip, "email change", "your password is wrong")
    if new == user.email:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "that is already your email")
    if _taken(db, new, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "that email already has an account")
    if not mail_is_set_up(db):
        if not code_ok(user, body.code):
            raise refuse(db, user, ip, "email change", "that authenticator code is wrong")
        _set_email(db, user, new)
        db.commit()
        return EmailChangeOut(status="changed", email=new)
    if _links_last_hour(db, user.id) >= LINKS_PER_HOUR:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"{LINKS_PER_HOUR} links in the last hour already; wait a bit",
        )
    token = encrypt(
        json.dumps(
            {
                "uid": user.id,
                "from": user.email,
                "to": new,
                "exp": int(time.time()) + LINK_MINUTES * 60,
            }
        )
    )
    base = get_settings().secflash_base_url.rstrip("/")
    link = f"{base}/settings/account?confirm_email={token}"
    queue_email(
        db,
        new,
        "Confirm your new SecFlash email",
        f"Someone (hopefully you) asked to use this address for the SecFlash account "
        f"{user.email}.\n\nOpen this link while logged in to SecFlash to confirm. It works for "
        f"{LINK_MINUTES} minutes:\n\n{link}\n\nIf this wasn't you, ignore this email and "
        "change your SecFlash password.",
    )
    log_event(
        db,
        "email_change_asked",
        f"{person_name(user)} asked to change their email; a link was sent to the new address",
        actor="user",
        data={"user_id": user.id},
    )
    db.commit()
    return EmailChangeOut(status="link_sent", email=new)


@router.post("/email/confirm", response_model=EmailChangeOut)
def confirm_email(
    body: EmailConfirm,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
) -> EmailChangeOut:
    """The link from the email, opened while logged in as the same person. It dies once the email
    changed (it names the old address) and after an hour."""
    user, ip = locked_user(db, current, request)
    try:
        data = json.loads(decrypt(body.token))
    except (ValueError, json.JSONDecodeError):
        data = {}
    if (
        data.get("uid") != user.id
        or data.get("from") != user.email
        or int(data.get("exp", 0)) < time.time()
        or not isinstance(data.get("to"), str)
    ):
        raise refuse(db, user, ip, "email confirm", "this link has expired or was already used")
    new = str(data["to"])
    if _taken(db, new, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "that email already has an account")
    _set_email(db, user, new)
    db.commit()
    return EmailChangeOut(status="changed", email=new)


def _seal_move(secret: str, user_id: int) -> str:
    return encrypt(
        json.dumps(
            {"s": secret, "uid": user_id, "for": "move", "exp": int(time.time()) + MOVE_SECONDS}
        )
    )


def _unseal_move(sealed: str, user_id: int) -> str | None:
    try:
        data = json.loads(decrypt(sealed))
    except (ValueError, json.JSONDecodeError):
        return None
    ok = (
        data.get("for") == "move"
        and data.get("uid") == user_id
        and int(data.get("exp", 0)) >= time.time()
    )
    return str(data["s"]) if ok and data.get("s") else None


@router.post("/two-factor/start", response_model=TotpStart)
def move_two_factor_start(
    body: TwoFactorMoveStart,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
) -> TotpStart:
    """Step 1 of moving two-factor to a new phone: the password and a code from the current app,
    then a new secret to scan. Nothing changes until step 2 checks a code from the new app."""
    user, ip = locked_user(db, current, request)
    if not verify_password(user.password_hash, body.password) or not code_ok(user, body.code):
        raise refuse(db, user, ip, "two-factor move", "that password or code is wrong")
    db.commit()  # the code is spent
    secret = totp.new_secret()
    return TotpStart(
        secret=secret,
        otpauth_uri=totp.otpauth_uri(secret, user.email),
        sealed=_seal_move(secret, user.id),
    )


@router.post("/two-factor/confirm", response_model=RecoveryCodes)
def move_two_factor_confirm(
    body: TwoFactorMoveConfirm,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
) -> RecoveryCodes:
    """Step 2: a code from the new app. The old secret is replaced (the old phone's codes stop
    working) and new recovery codes are made, shown once."""
    user, ip = locked_user(db, current, request)
    secret = _unseal_move(body.sealed, user.id)
    if secret is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this step expired, start again")
    step = totp.matching_step(secret, body.code)
    if step is None:
        raise refuse(db, user, ip, "two-factor move", "that code from the new app is wrong")
    user.totp_secret_enc = encrypt(secret)
    user.totp_last_step = step
    codes, hashes = new_recovery_codes()
    user.recovery_code_hashes = hashes
    log_event(
        db,
        "two_factor_moved",
        f"Two-factor moved to a new app by {person_name(user)}; new recovery codes made",
        actor="user",
    )
    db.commit()
    return RecoveryCodes(recovery_codes=codes)
