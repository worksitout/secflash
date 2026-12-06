"""Two-factor codes (TOTP, authenticator app) and the sealed secret used during setup.

During setup the new secret travels to the browser and back sealed (encrypted with an
expiry), so nothing is stored until the first code checks out.
Uses: pyotp, app.security.crypto. Used by: app.routes.auth.
"""

import hmac
import json
import time
from datetime import UTC, datetime

import pyotp

from app.security.crypto import decrypt, encrypt

ISSUER = "SecFlash"
SEAL_SECONDS = 15 * 60


def new_secret() -> str:
    return pyotp.random_base32()


def otpauth_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email or "admin", issuer_name=ISSUER)


def matching_step(secret: str, code: str, after: int | None = None) -> int | None:
    """The 30-second time step the code belongs to (now, or one step either side), or None.
    Steps at or before `after` (the last one used) are refused, so a code seen once, over a
    shoulder or in a phished session, can't be replayed within its window."""
    code = code.strip().replace(" ", "")
    if not (code.isascii() and code.isdigit()):  # isdigit() alone takes other scripts' digits
        return None
    totp = pyotp.TOTP(secret)
    now = time.time()
    for offset in (0, -1, 1):
        step = totp.timecode(datetime.fromtimestamp(now, UTC)) + offset
        if after is not None and step <= after:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def seal(secret: str) -> str:
    return encrypt(json.dumps({"s": secret, "exp": int(time.time()) + SEAL_SECONDS}))


def unseal(sealed: str) -> str:
    try:
        data = json.loads(decrypt(sealed))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("bad setup token") from exc
    if int(data.get("exp", 0)) < time.time():
        raise ValueError("setup token expired, start again")
    return str(data["s"])
