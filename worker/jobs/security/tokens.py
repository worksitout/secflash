"""Reads a JWT the way an attacker would: base64-decodes its header and payload (never verifies
or replays it) and says what it is. A Supabase service_role key, an admin token, a Firebase login
token or a Google service-account token is critical on a public page; a Supabase anon key is
public by design. Only claim names and the verdict are kept, never the token.
Uses: base64, json. Used by: worker.jobs.security.gitleaks, worker.jobs.re_exposure.leaks.
"""

import base64
import binascii
import json
import re
import time
from typing import Any

TIERS = ("suspicious", "medium", "high")
_PRIV_CLAIM = re.compile(r"\b(admin\w*|superuser|owner|root|service)\b|^\*$", re.I)
_PII_CLAIMS = {"email", "phone_number", "name", "address", "birthdate", "given_name", "family_name"}
YEAR = 365 * 24 * 3600


def _b64json(part: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        out = json.loads(raw)
    except (binascii.Error, ValueError):
        return None
    return out if isinstance(out, dict) else None


def _step(tier: str, by: int) -> str:
    return TIERS[max(0, min(len(TIERS) - 1, TIERS.index(tier) + by))]


def jwt_verdict(token: str, now: float | None = None) -> dict[str, Any] | None:
    """What a JWT is, from its decoded header and payload (never verified or replayed). Returns
    the kind, tier, claim names and whether it's public by design; None if it isn't a JWT."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header, payload = _b64json(parts[0]), _b64json(parts[1])
    if header is None or payload is None:
        return None
    iss, role = str(payload.get("iss", "")), payload.get("role")
    base = {"claims": sorted(str(k)[:30] for k in payload)[:20]}
    if role == "anon" and (iss == "supabase" or "ref" in payload):
        return {**base, "kind": "supabase_anon", "tier": "suspicious", "public": True}
    hasura = payload.get("https://hasura.io/jwt/claims")
    roles = [payload.get(k) for k in ("role", "roles", "groups", "scope", "permissions")]
    if isinstance(hasura, dict):
        roles.append(hasura.get("x-hasura-default-role"))
    flat = [str(x) for r in roles for x in (r if isinstance(r, list) else str(r or "").split())]
    if role == "service_role" and (iss == "supabase" or "ref" in payload):
        kind, tier = "supabase_service_role", "high"
    elif iss.startswith("https://securetoken.google.com/"):
        kind, tier = "firebase_id_token", "high"
    elif iss.endswith(".iam.gserviceaccount.com"):
        kind, tier = "service_account", "high"
    elif any(_PRIV_CLAIM.search(x) for x in flat) or payload.get("is_admin") is True:
        kind, tier = "admin_token", "high"
    elif str(header.get("alg", "")).lower() == "none" or not parts[2]:
        kind, tier = "unsigned", "medium"
    elif re.search(r"\.\./|[|;]", str(header.get("kid", ""))) or "jku" in header or "x5u" in header:
        kind, tier = "key_location", "medium"
    elif _PII_CLAIMS & set(payload):
        kind, tier = "personal_data", "medium"
    else:
        kind, tier = "login_token", "medium"
    now = time.time() if now is None else now
    exp, iat = payload.get("exp"), payload.get("iat")
    expired = isinstance(exp, (int, float)) and exp < now
    long_lived = not isinstance(exp, (int, float)) or (
        isinstance(iat, (int, float)) and exp - iat > YEAR
    )
    if expired:
        tier = _step(tier, -1)
    elif long_lived:
        tier = _step(tier, 1)
    return {
        **base,
        "kind": kind,
        "tier": tier,
        "public": False,
        "expired": expired,
        "long_lived": long_lived,
    }


JWT_LABELS = {
    "supabase_service_role": "Supabase service_role key (skips every database rule)",
    "supabase_anon": "Supabase anon key",
    "firebase_id_token": "a user's Firebase login token",
    "service_account": "Google service-account token",
    "admin_token": "admin-level login token",
    "unsigned": "unsigned token (alg none)",
    "key_location": "token whose header points at its own key location",
    "personal_data": "token carrying personal data",
    "login_token": "login token",
}
