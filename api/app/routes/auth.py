"""First-run setup, login with required two-factor, password reset with a recovery code, logout,
accepting an invite, the current user and new recovery codes. Making invites and managing users
and their roles live in app.routes.users; your own account and sessions in app.routes.account
and app.routes.sessions.

No public sign-up: setup works only while there are no users (and never in the hosted version,
where the management API makes the first admin's invite link); everyone else needs an invite
link. Two-factor is always required (Agent rule 20), also after signing in through the
provider (app.routes.oidc makes the same half-done session the password does).
Uses: app.security.*, app.models. Used by: app.main, app.routes (account, users).
"""

import hashlib

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import client_ip, current_session, current_user
from app.models import Invite, User, UserSession
from app.schemas.auth import (
    AcceptInvite,
    LoginRequest,
    LoginStep,
    NewRecoveryCodesRequest,
    RecoveryCodes,
    ResetPasswordRequest,
    SetupRequest,
    SetupState,
    TotpStart,
    TotpStartRequest,
    TwoFactorRequest,
    UserOut,
)
from app.security import ratelimit, totp
from app.security.crypto import decrypt, encrypt
from app.security.passwords import (
    hash_password,
    new_recovery_codes,
    use_recovery_code,
    verify_password,
)
from app.security.pwned import is_breached
from app.security.sessions import (
    COOKIE,
    clear_cookie,
    create_session,
    end_all_sessions,
    end_session,
    set_cookie,
    user_agent,
)
from app.services import limits
from app.services.actor import person_name
from app.services.events import log_event
from core import cloud_mode

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _user_count(db: Session) -> int:
    return int(db.scalar(select(func.count()).select_from(User)) or 0)


@router.get("/setup", response_model=SetupState)
def setup_state(db: Session = Depends(get_db)) -> SetupState:
    return SetupState(needs_setup=cloud_mode.first_run_setup_open() and _user_count(db) == 0)


@router.post("/totp/start", response_model=TotpStart)
def totp_start(body: TotpStartRequest | None = None) -> TotpStart:
    """A fresh two-factor secret for the setup or invite screen. The email (only the label the
    authenticator app shows) comes in the body, so it stays out of access logs."""
    secret = totp.new_secret()
    email = body.email if body else ""
    return TotpStart(
        secret=secret, otpauth_uri=totp.otpauth_uri(secret, email), sealed=totp.seal(secret)
    )


def reject_if_breached(password: str) -> None:
    """Refuse a password that has shown up in a known breach (HIBP). Safe-fails open if HIBP is
    down, so it never locks someone out of setting a password."""
    if is_breached(password):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "This password has appeared in a data breach. Please choose a different one.",
        )


def _create_user(db: Session, body: SetupRequest, *, is_admin: bool) -> tuple[User, list[str]]:
    try:
        secret = totp.unseal(body.sealed)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    step = totp.matching_step(secret, body.code)
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "two-factor code is wrong, try again")
    reject_if_breached(body.password)
    email = str(body.email).lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "that email already has an account")
    codes, hashes = new_recovery_codes()
    user = User(
        email=email,
        password_hash=hash_password(body.password),
        totp_secret_enc=encrypt(secret),
        totp_last_step=step,
        recovery_code_hashes=hashes,
        is_admin=is_admin,
    )
    db.add(user)
    db.flush()
    return user, codes


@router.post("/setup", response_model=RecoveryCodes)
def setup(
    body: SetupRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
) -> RecoveryCodes:
    # Lock the users table so two setup requests can't both create an admin.
    if not cloud_mode.first_run_setup_open():
        raise HTTPException(status.HTTP_403_FORBIDDEN, cloud_mode.SETUP_CLOSED)
    db.execute(select(func.pg_advisory_xact_lock(0x5EC_5E70)))
    if _user_count(db) > 0:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "setup is already done")
    user, codes = _create_user(db, body, is_admin=True)
    token = create_session(
        db, user, mfa_passed=True, ip=client_ip(request), user_agent=user_agent(request)
    )
    log_event(
        db, "setup_done", f"Admin account created for {person_name(user)}", actor="user", user=user
    )
    db.commit()
    set_cookie(response, token, mfa_passed=True)
    return RecoveryCodes(recovery_codes=codes)


@router.post("/login", response_model=LoginStep)
def login(
    body: LoginRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
) -> LoginStep:
    ip = client_ip(request)
    email = str(body.email).lower()
    if ratelimit.is_locked(db, email, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many tries, wait 15 minutes")
    user = db.scalar(select(User).where(User.email == email))
    ok = verify_password(user.password_hash if user else None, body.password)
    if not ok or user is None:
        ratelimit.record_attempt(db, email, ip, False)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "email or password is wrong")
    token = create_session(db, user, mfa_passed=False, ip=ip, user_agent=user_agent(request))
    db.commit()
    set_cookie(response, token, mfa_passed=False)
    return LoginStep()


@router.post("/two-factor", response_model=UserOut)
def two_factor(
    body: TwoFactorRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
    sess: UserSession = Depends(current_session),
    token: str | None = Cookie(default=None, alias=COOKIE),
) -> User:
    ip = client_ip(request)
    # Row lock: two requests racing with the same code can't both use its time step.
    user = db.get(User, sess.user_id, with_for_update=True)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    if ratelimit.is_locked(db, user.email, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many tries, wait 15 minutes")
    step = totp.matching_step(decrypt(user.totp_secret_enc), body.code, after=user.totp_last_step)
    ok = step is not None
    if step is not None:
        user.totp_last_step = step
    else:
        remaining = use_recovery_code(list(user.recovery_code_hashes or []), body.code)
        if remaining is not None:
            user.recovery_code_hashes = remaining
            ok = True
            log_event(
                db,
                "recovery_code_used",
                f"Recovery code used by {person_name(user)}",
                actor="user",
                user=user,
            )
    if not ok:
        ratelimit.record_attempt(db, user.email, ip, False, stage="two-factor")
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "code is wrong")
    ratelimit.record_attempt(db, user.email, ip, True)
    end_session(db, token)
    # A full session remembers how the first step was passed (password or the provider).
    method = sess.login_method or "password"
    new_token = create_session(
        db, user, mfa_passed=True, ip=ip, user_agent=user_agent(request), method=method
    )
    log_event(
        db,
        "login",
        f"{person_name(user)} logged in" + (" through their provider" if method == "oidc" else ""),
        actor="user",
        data={"method": method, "ip": ip},
        user=user,
    )
    db.commit()
    set_cookie(response, new_token, mfa_passed=True)
    return user


@router.post("/reset-password", status_code=204)
def reset_password(
    body: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)
) -> None:
    """Set a new password with one of the saved recovery codes — a forgotten-password path that
    needs no email server. The code is spent; two-factor is still required at the next login."""
    ip = client_ip(request)
    email = str(body.email).lower()
    if ratelimit.is_locked(db, email, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many tries, wait 15 minutes")
    user = db.scalar(select(User).where(User.email == email))
    remaining = (
        use_recovery_code(list(user.recovery_code_hashes or []), body.recovery_code.strip())
        if user
        else None
    )
    if user is None or remaining is None:
        ratelimit.record_attempt(db, email, ip, False, stage="reset")
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "email or recovery code is wrong")
    reject_if_breached(body.new_password)
    user.recovery_code_hashes = remaining
    user.password_hash = hash_password(body.new_password)
    # Whoever knew the old password may still be logged in: a reset signs out everywhere.
    end_all_sessions(db, user.id)
    log_event(
        db,
        "password_reset",
        f"Password reset with a recovery code by {person_name(user)}",
        actor="user",
        user=user,
    )
    db.commit()


@router.post("/logout", status_code=204)
def logout(
    response: Response,
    db: Session = Depends(get_db),
    token: str | None = Cookie(default=None, alias=COOKIE),
) -> None:
    end_session(db, token)
    db.commit()
    clear_cookie(response)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)) -> User:
    return user


@router.post("/recovery-codes", response_model=RecoveryCodes)
def regenerate_recovery_codes(
    body: NewRecoveryCodesRequest,
    request: Request,
    db: Session = Depends(get_db),
    current: User = Depends(current_user),
) -> RecoveryCodes:
    """New recovery codes (the old ones stop working). Asks again who you are, with the password
    or a current authenticator code, so a session left open can't mint codes that get past
    two-factor later. Wrong answers count toward the login lockout."""
    ip = client_ip(request)
    # Row lock, like the two-factor step: one authenticator code can't be spent twice at once.
    user = db.get(User, current.id, with_for_update=True)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    if ratelimit.is_locked(db, user.email, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many tries, wait 15 minutes")
    if body.password:
        ok = verify_password(user.password_hash, body.password)
    elif body.code.strip():
        step = totp.matching_step(
            decrypt(user.totp_secret_enc), body.code, after=user.totp_last_step
        )
        ok = step is not None
        if step is not None:
            user.totp_last_step = step
    else:
        raise HTTPException(422, "enter your password or a code from your authenticator app")
    if not ok:
        ratelimit.record_attempt(db, user.email, ip, False, stage="recovery codes")
        db.commit()
        # 403, not 401: the session is fine, only this answer was wrong.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "that password or code is wrong")
    codes, hashes = new_recovery_codes()
    user.recovery_code_hashes = hashes
    log_event(db, "recovery_codes_new", f"New recovery codes for {person_name(user)}", actor="user")
    db.commit()
    return RecoveryCodes(recovery_codes=codes)


def invite_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@router.post("/invites/accept", response_model=RecoveryCodes)
def accept_invite(
    body: AcceptInvite,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
) -> RecoveryCodes:
    inv = db.scalar(
        select(Invite).where(Invite.token_hash == invite_hash(body.token)).with_for_update()
    )
    if inv is None or inv.used_at is not None or inv.expires_at < utcnow():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invite link is not valid")
    limits.check_person(db, joining=True)  # the plan may have shrunk since the link was made
    user, codes = _create_user(db, body, is_admin=inv.is_admin)
    inv.used_at = utcnow()
    token = create_session(
        db, user, mfa_passed=True, ip=client_ip(request), user_agent=user_agent(request)
    )
    log_event(db, "user_joined", f"{person_name(user)} joined by invite", actor="user", user=user)
    db.commit()
    set_cookie(response, token, mfa_passed=True)
    return RecoveryCodes(recovery_codes=codes)
