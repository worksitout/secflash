"""Server-side two-factor reset for one user who lost their authenticator app and recovery codes:
a new authenticator secret and new recovery codes, shown once in the terminal, the user's failed
logins cleared, the reset written to the activity log. Two-factor stays on (Agent rule 20); only
someone with a shell on the server can run it:
    docker compose exec api python -m app.reset_two_factor --user-id 1
Uses: app.db, app.models, app.security (crypto, passwords, totp), app.services.events.
Used by: the person running the server (docs: Settings, Account).
"""

import argparse
import sys

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.models import LoginAttempt, User
from app.security import totp
from app.security.crypto import encrypt
from app.security.passwords import new_recovery_codes
from app.services.events import log_event


def reset(db: Session, user_id: int) -> tuple[str, list[str]]:
    """Give the user a new secret and recovery codes; returns (otpauth address, codes)."""
    user = db.get(User, user_id, with_for_update=True)
    if user is None:
        raise LookupError(f"no user with id {user_id}")
    secret = totp.new_secret()
    user.totp_secret_enc = encrypt(secret)
    user.totp_last_step = None
    codes, hashes = new_recovery_codes()
    user.recovery_code_hashes = hashes
    db.execute(delete(LoginAttempt).where(LoginAttempt.email == user.email))
    log_event(
        db,
        "two_factor_reset",
        f"Two-factor reset on the server for user {user_id}",
        actor="system",
        user=user,
    )
    db.commit()
    return totp.otpauth_uri(secret, user.email), codes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reset one user's two-factor on this server.")
    parser.add_argument("--user-id", type=int, required=True)
    args = parser.parse_args(argv)
    db = get_sessionmaker()()
    try:
        uri, codes = reset(db, args.user_id)
    except LookupError as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        db.close()
    print("Add this to your authenticator app (paste it, or turn it into a QR code):")
    print(uri)
    print("\nNew recovery codes, each works once. Save them now; they are not shown again:")
    print("\n".join(codes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
