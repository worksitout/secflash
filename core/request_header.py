"""The custom request header an app can have (App settings, admins only), for example Vercel's
"Protection Bypass for Automation" header so a protected preview can be scanned. The value is a
secret: stored encrypted, never returned to the browser or MCP, never logged, and sent only to
the app's own origin (scheme, host and port). A request to any other host, or a redirect away from
the app's origin, goes without it.

ScopedHeader.apply() is the one place that decides, called on every request and redirect hop by
core.targets.guarded_client; the page visit, ZAP, Nuclei and the load test scope it the same way
(see their modules). strip() drops it with the other credential headers (Authorization, Cookie,
Set-Cookie) from anything stored, as for HAR files, and redact() takes its value
out of stored text.

Uses: re, urllib. Used by: core.targets, app.services.app_update (checking the name), worker jobs.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

MAX_NAME = 128
MAX_VALUE = 4096
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
# Headers that would change how the request is routed, sized or who it logs in as.
FORBIDDEN = frozenset(
    {
        "host",
        "cookie",
        "authorization",
        "content-length",
        "content-type",
        "connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "keep-alive",
        "expect",
    }
)
FORBIDDEN_PREFIXES = ("sec-", "proxy-")
# Always dropped from anything stored (HAR files, samples); the app's own header joins them.
CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "proxy-authorization"})
HIDDEN = "[hidden]"


class HeaderInvalid(ValueError):
    """A header name or value that can't be saved; the message says why."""


def check_name(raw: str) -> str:
    name = raw.strip()
    if not name:
        raise HeaderInvalid("Give the header's name.")
    if len(name) > MAX_NAME or not _TOKEN.match(name):
        raise HeaderInvalid(
            f"{name[:40]!r} isn't a header name: letters, digits and - only (like "
            "x-vercel-protection-bypass)."
        )
    low = name.lower()
    if low in FORBIDDEN or low.startswith(FORBIDDEN_PREFIXES):
        raise HeaderInvalid(
            f"{name} can't be set here: SecFlash or the browser controls it. Host, Cookie, "
            "Authorization, Content-Length and Sec-/Proxy- headers are refused."
        )
    return name


def check_value(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise HeaderInvalid("Give the header's value.")
    if len(value) > MAX_VALUE or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise HeaderInvalid("The value must be one line of plain text, at most 4096 characters.")
    return value


def origin_of(url: str) -> str:
    """scheme://host[:port] in lower case, with the default port left out."""
    p = urlsplit(url.strip())
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    if port in (None, {"http": 80, "https": 443}.get(scheme)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


@dataclass(frozen=True)
class ScopedHeader:
    """One header for one origin. repr never shows the value."""

    name: str
    value: str = field(repr=False)
    origin: str

    def applies(self, url: str) -> bool:
        return origin_of(url) == origin_of(self.origin)

    def apply(self, request: httpx.Request) -> None:
        """Add the header to a request to the app's origin; take it off any other (a redirect
        hop to another host carries the headers of the request before it)."""
        if self.name in request.headers:
            del request.headers[self.name]
        if self.applies(str(request.url)):
            request.headers[self.name] = self.value

    def for_url(self, url: str) -> dict[str, str]:
        """The header as a dict for a request to `url`, empty for any other origin."""
        return {self.name: self.value} if self.applies(url) else {}


def strip(headers: Mapping[str, Any], extra: Iterable[str] = ()) -> dict[str, Any]:
    """Headers without credentials (and without the app's own header names in `extra`), for
    anything stored."""
    drop = CREDENTIAL_HEADERS | {e.lower() for e in extra if e}
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def redact(obj: Any, secret: str | None) -> Any:
    """A copy of a JSON-like value with every occurrence of `secret` replaced by [hidden]."""
    if not secret:
        return obj
    if isinstance(obj, str):
        return obj.replace(secret, HIDDEN)
    if isinstance(obj, dict):
        return {k: redact(v, secret) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, secret) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact(v, secret) for v in obj)
    return obj
