"""The one web address the worker's Chromium may load to make a report PDF: SecFlash's own
dashboard. It is not a scan target, so it doesn't go through the scan guard (core.targets), which
would refuse the compose network. Instead the browser is pinned to this single scheme, host and
port (worker.jobs.pdf_render), the way core.pinned_http pins the sign-in provider's client.
The address comes from the install's own settings, never from a request or the database.

Uses: core.config. Used by: worker.jobs.pdf_render.
"""

from dataclasses import dataclass
from urllib.parse import urlsplit

from core.config import get_settings


class OriginInvalid(ValueError):
    """The configured address can't be used to render PDFs."""


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    def allows(self, url: str) -> bool:
        """Whether a URL is on this origin: same scheme, host and port, and no user or password."""
        try:
            return parse(url, strict=False) == self
        except OriginInvalid:
            return False


def parse(url: str, *, strict: bool = True) -> Origin:
    """The origin of a URL. Strict (a configured address): it must be an origin only, with no
    path, query or fragment."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise OriginInvalid("The address starts with http:// or https://.")
    if parts.username or parts.password:
        raise OriginInvalid("The address has no user or password.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise OriginInvalid("The address needs a host.")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise OriginInvalid("The port is a number from 1 to 65535.") from exc
    if strict and (parts.path.strip("/") or parts.query or parts.fragment):
        raise OriginInvalid("The address has no path, ?query or #part.")
    return Origin(scheme, host, port)


def render_origin() -> Origin:
    """SecFlash's own web address as the worker reaches it: WEB_INTERNAL_URL (the web service
    inside the compose network), or SECFLASH_BASE_URL when that isn't set."""
    s = get_settings()
    return parse(s.web_internal_url or s.secflash_base_url)
