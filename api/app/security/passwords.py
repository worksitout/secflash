"""Password and recovery-code hashing with argon2.

Uses: argon2-cffi. Used by: app.routes.auth, app.security.totp (recovery codes).
"""

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()

# A real hash to verify against when the email is unknown, so timing doesn't leak which
# emails exist.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_recovery_codes(n: int = 10) -> tuple[list[str], list[str]]:
    """Returns (codes to show once, hashes to store)."""
    codes = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(n)]
    return codes, [_hasher.hash(c) for c in codes]


def use_recovery_code(hashes: list[str], code: str) -> list[str] | None:
    """If code matches one stored hash, return the list without it; else None."""
    code = code.strip().lower()
    for i, h in enumerate(hashes):
        if verify_password(h, code):
            return hashes[:i] + hashes[i + 1 :]
    return None
