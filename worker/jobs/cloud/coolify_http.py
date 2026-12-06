"""HTTP for the Coolify check: a client pinned to the one host the person saved, through the SSRF
guard on every request (core.targets; the address is user input), no redirects, no proxy
settings; a GET with the same plain errors as the other hosting checks; and Coolify's own version
file, read from its fixed CDN host without the token. The token travels only in the header of the
pinned client; no error here contains it.

Uses: httpx, core.targets, worker.jobs.cloud.base. Used by: worker.jobs.cloud.coolify.
"""

from typing import Any
from urllib.parse import urlsplit

import httpx

from core.targets import TargetBlocked, guarded_client
from worker.jobs.cloud.base import TIMEOUT, CloudError, Missing, Refused

# Coolify's own list of its newest versions, the one an instance reads to offer an upgrade.
VERSIONS_URL = "https://cdn.coollabs.io/coolify/versions.json"


def client(base: str, token: str) -> httpx.Client:
    """A guarded client for `base` (a cleaned https address) that reaches that host only."""
    parts = urlsplit(base)
    ports = [parts.port] if parts.port else []
    c = guarded_client(
        ports, timeout=TIMEOUT, follow_redirects=False, only_hosts={parts.hostname or ""}
    )
    c.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})
    return c


def get(c: httpx.Client, url: str) -> httpx.Response:
    try:
        r = c.get(url)
    except TargetBlocked as exc:
        raise CloudError(f"SecFlash doesn't reach that Coolify address: {exc}.") from exc
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach Coolify: {type(exc).__name__}") from exc
    if r.status_code in (401, 403):
        raise Refused(
            f"Coolify refused the token (HTTP {r.status_code}). Check that it's still valid, "
            "has the read permission, and that API access is on (Settings, Advanced)."
        )
    if 300 <= r.status_code < 400:
        raise CloudError(
            "Coolify answered with a redirect, which SecFlash doesn't follow. Check the address."
        )
    if r.status_code == 429:
        raise CloudError("Coolify says too many requests. The next check tries again.")
    if r.status_code >= 400:
        error = Missing if r.status_code == 404 else CloudError
        raise error(f"Coolify answered HTTP {r.status_code} for {url.split('?')[0]}.")
    return r


def get_json(c: httpx.Client, url: str) -> Any:
    try:
        return get(c, url).json()
    except ValueError as exc:
        raise CloudError("Coolify's answer couldn't be read. Is the address a Coolify?") from exc


def latest_version() -> str:
    """The newest stable Coolify version, from Coolify's own version file."""
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False) as c:
        try:
            r = c.get(VERSIONS_URL)
            data = r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError) as exc:
            raise CloudError("Coolify's version file couldn't be read.") from exc
    if not isinstance(data, dict):
        raise CloudError("Coolify's version file couldn't be read.")
    for path in (("coolify", "v4", "version"), ("stable", "coolify", "version")):
        node: Any = data
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, str) and node:
            return node
    raise CloudError("Coolify's version file has no version.")
