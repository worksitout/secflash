"""The address of the Coolify instance a person typed (or Coolify Cloud when it is empty). The
saved API token is sent there, so it is checked the way a scan target is (core.targets: https
only, no login part, no internal names, no private or local addresses; resolve=True also looks
the name up), and every request to it goes through the guard again (worker.jobs.cloud.coolify).

Uses: core.targets. Used by: app.services.settings, worker.jobs.cloud.coolify.
"""

import re
from urllib.parse import urlsplit

from core.targets import TargetBlocked, check_url, check_url_resolved

COOLIFY_CLOUD = "https://app.coolify.io"
EXAMPLE = "The Coolify address looks like https://coolify.example.com."


class CoolifyUrlInvalid(ValueError):
    """Says what a typed Coolify address has to look like. Never holds a token."""


def clean_coolify_url(value: str, *, resolve: bool = False) -> str:
    """https://host[:port][/path] with no trailing slash; empty is Coolify Cloud."""
    raw = value.strip().rstrip("/") or COOLIFY_CLOUD
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise CoolifyUrlInvalid(EXAMPLE) from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise CoolifyUrlInvalid("The Coolify address starts with https://.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise CoolifyUrlInvalid("The Coolify address is only the address: no login, ? or # part.")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)*", parts.path) or ".." in parts.path:
        raise CoolifyUrlInvalid(EXAMPLE)
    ports = [port] if port else []
    try:
        if resolve:
            check_url_resolved(raw, ports)
        else:
            check_url(raw, ports)
    except TargetBlocked as exc:
        raise CoolifyUrlInvalid(
            f"That Coolify address can't be used: {exc}. SecFlash only reaches public addresses."
        ) from exc
    netloc = parts.hostname.lower() + (f":{port}" if port and port != 443 else "")
    return f"https://{netloc}{parts.path}"
