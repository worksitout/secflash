"""Step-up checks for sensitive actions by someone already logged in: lock the person's row (one
code can't be spent twice at once) after the login lockout, check a current authenticator code
(never a recovery code, never one used before), and count a wrong answer toward the lockout.

Uses: app.security (ratelimit, totp, crypto), app.deps (client_ip), app.models.User.
Used by: app.routes.account (password, email, two-factor move), app.routes.settings (show a key).
"""

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.deps import client_ip
from app.models import User
from app.security import ratelimit, totp
from app.security.crypto import decrypt


def locked_user(db: Session, current: User, request: Request) -> tuple[User, str]:
    """The person's row, locked (one code can't be spent twice at once), after the lockout."""
    ip = client_ip(request)
    user = db.get(User, current.id, with_for_update=True)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    if ratelimit.is_locked(db, user.email, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many tries, wait 15 minutes")
    return user, ip


def refuse(db: Session, user: User, ip: str, stage: str, why: str) -> HTTPException:
    """Count a wrong answer toward the lockout and say so (403: the session is fine)."""
    ratelimit.record_attempt(db, user.email, ip, False, stage=stage)
    db.commit()
    return HTTPException(status.HTTP_403_FORBIDDEN, why)


def code_ok(user: User, code: str) -> bool:
    """A current authenticator code (not a recovery code), never one used before. Marks it used."""
    step = totp.matching_step(decrypt(user.totp_secret_enc), code, after=user.totp_last_step)
    if step is None:
        return False
    user.totp_last_step = step
    return True
