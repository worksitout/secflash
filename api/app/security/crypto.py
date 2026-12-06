"""Encrypts stored secrets (API keys, TOTP secrets) with the install's key from .env.

The key (SECFLASH_SECRET_KEY) is a Fernet key. The restic backups leave it out; a .sfbk backup
file holds it, inside the part the backup password encrypts (worker.jobs.backup). keyed_id
gives a value an id only this install can make (HMAC with that key), for telling two values
apart without keeping either.
Uses: cryptography (Fernet), hmac, core.config. Used by: app.services.settings,
app.security.auth, worker.jobs.secret_head.
"""

import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from core.config import get_settings


class SecretKeyMissing(RuntimeError):
    pass


def _fernet() -> Fernet:
    key = get_settings().secflash_secret_key
    if not key:
        raise SecretKeyMissing("SECFLASH_SECRET_KEY is not set")
    return Fernet(key.encode())


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:  # wrong key or tampered value
        raise ValueError("could not decrypt stored secret") from exc


def keyed_id(value: str, purpose: str) -> str | None:
    """16 hex characters that name value without giving it away: HMAC-SHA256 with the install's
    key, so the same value gets the same id on this install only. `purpose` keeps ids made for
    different things apart. None when the install has no key: no id is better than a plain hash."""
    key = get_settings().secflash_secret_key
    if not key or not value:
        return None
    msg = purpose.encode() + b"\0" + value.encode("utf-8", errors="replace")
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()[:16]


def generate_key() -> str:
    return Fernet.generate_key().decode()
