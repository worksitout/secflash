"""Breached-password check: is this password in a known public breach?

Uses the Have I Been Pwned "Pwned Passwords" range API with k-anonymity, so the password never
leaves as plaintext — only the first 5 hex chars of its SHA-1 are sent, and the match is done
locally against the returned suffixes.
Uses: hashlib, httpx. Used by: the password-setting paths (setup, reset, account change).
"""

import hashlib

import httpx

_API = "https://api.pwnedpasswords.com/range/"


def is_breached(password: str) -> bool:
    """True if the password appears in a breach corpus (seen at least once).

    This calls a fixed, trusted external API (HIBP), not a user-supplied scan target, so it does
    not go through core.targets (the SSRF guard) — a plain httpx call is correct. SHA-1 is required
    by the API, not used for security. Any network or HTTP error returns False: a down API must
    never lock someone out of setting a password.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324 (HIBP needs SHA-1)
    prefix, suffix = digest[:5], digest[5:]
    try:
        r = httpx.get(_API + prefix, headers={"Add-Padding": "true"}, timeout=5.0)
        r.raise_for_status()
    except httpx.HTTPError:
        return False
    for line in r.text.splitlines():
        found, _, count = line.partition(":")
        if found.strip() == suffix and count.strip().isdigit() and int(count) > 0:
            return True
    return False
