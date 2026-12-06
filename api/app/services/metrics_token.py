"""The one token that opens the metrics endpoint. It is "sfp_" + 43 random characters, shown once;
only its SHA-256 hash is kept, with its first characters and when it was made. Making a new one
replaces the old one; with none saved the endpoint is off.

Uses: app.services.settings. Used by: app.routes.metrics.
"""

import hashlib
import hmac
import secrets

from sqlalchemy.orm import Session

from app.db import utcnow
from app.services.settings import get_setting, set_setting

# Their own route only: these keys aren't in the settings the dashboard may write.
HASH, PREFIX, MADE = "metrics_token_hash", "metrics_token_prefix", "metrics_token_made"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create(db: Session) -> str:
    """Make the token, replacing any earlier one. Returns it in plain, to show once."""
    plain = "sfp_" + secrets.token_urlsafe(32)
    set_setting(db, HASH, _hash(plain), secret=False)
    set_setting(db, PREFIX, plain[:8], secret=False)
    set_setting(db, MADE, utcnow().isoformat(), secret=False)
    return plain


def revoke(db: Session) -> None:
    for key in (HASH, PREFIX, MADE):
        set_setting(db, key, "", secret=False)


def info(db: Session) -> dict[str, str | bool | None]:
    """Whether a token exists, how it starts and when it was made. Never the token or its hash."""
    on = bool(get_setting(db, HASH))
    return {
        "enabled": on,
        "prefix": get_setting(db, PREFIX) if on else None,
        "created_at": get_setting(db, MADE) if on else None,
    }


def enabled(db: Session) -> bool:
    return bool(get_setting(db, HASH))


def matches(db: Session, given: str) -> bool:
    saved = get_setting(db, HASH)
    return bool(saved) and hmac.compare_digest(saved, _hash(given))
