"""Which pages a speed test measures: legal pages (privacy, terms, cookie policy, imprint...) are
left out by default, a scan may name its own list (at most MAX_PAGES, all on the app's own
origin and inside its scan scope), and with no list the app's saved pages are used.

Uses: core.scope, urllib (stdlib). Used by: app.services.scans (checks a scan's page list),
app.routes.apps (the New scan page picker), worker.jobs.speed.
"""

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from core.scope import in_scope, parse_patterns

MAX_PAGES = 20

# Path or label words that mark a legal page. Whole words, so "/terms" and "/terms-of-service"
# match but "/determination" doesn't.
_LEGAL_WORDS = {
    "privacy",
    "terms",
    "tos",
    "conditions",
    "cookie",
    "cookies",
    "imprint",
    "impressum",
    "legal",
    "legales",
    "gdpr",
    "dsgvo",
    "ccpa",
    "disclaimer",
    "agb",
    "eula",
    "policy",
    "policies",
    "datenschutz",
    "privacidad",
    "confidentialite",
    "nutzungsbedingungen",
}
# Compound words some languages glue together ("datenschutzerklaerung", "cookiepolicy").
_LEGAL_PARTS = ("datenschutz", "impressum", "privacy", "cookiepolicy", "disclaimer")
_WORD = re.compile(r"[a-z0-9]+")


def is_legal(url: str, label: str = "") -> bool:
    """True for a privacy policy, terms, cookie policy, imprint/impressum, legal notice, GDPR or
    disclaimer page, judged by its URL path and label."""
    text = f"{urlsplit(url).path} {label}".lower()
    words = _WORD.findall(text)
    return any(w in _LEGAL_WORDS for w in words) or any(p in w for w in words for p in _LEGAL_PARTS)


def on_origin(url: str, app_url: str) -> bool:
    """True if `url` is the app's home address or a page under it (same scheme, host and port)."""
    base = app_url.rstrip("/")
    return url == base or url.startswith(base + "/")


def default_pages(saved: Iterable[tuple[str, str]], app_url: str) -> list[str]:
    """The pages a speed test measures when the scan names none: the saved pages (url, label),
    or the home page, without legal pages (unless that would leave nothing)."""
    pages = [(u, label) for u, label in saved] or [(app_url.rstrip("/") + "/", "Home")]
    kept = [u for u, label in pages if not is_legal(u, label)]
    return kept or [u for u, _ in pages]


def check_pages(
    raw: Any, app_url: str, scope_include: str | None, scope_exclude: str | None
) -> list[str]:
    """A scan's page list, checked: a list of 1 to MAX_PAGES full URLs on the app's origin and
    inside its scan scope. Repeats are dropped, a fragment is cut off and the bare origin becomes
    the home page. Raises ValueError with a reason the person can read."""
    if not isinstance(raw, list) or not all(isinstance(u, str) for u in raw):
        raise ValueError("speed pages must be a list of page addresses")
    inc, excl = parse_patterns(scope_include), parse_patterns(scope_exclude)
    out: list[str] = []
    for item in raw:
        url = item.strip().split("#", 1)[0]
        if not url or any(c.isspace() or ord(c) < 32 for c in url):
            raise ValueError(f"{item!r} is not a page address")
        if not on_origin(url, app_url):
            raise ValueError(f"{url} is not on {app_url.rstrip('/')}")
        if url == app_url.rstrip("/"):
            url += "/"
        if not in_scope(url, inc, excl):
            raise ValueError(f"{url} is outside the scan scope")
        if url not in out:
            out.append(url)
    if not out:
        raise ValueError("pick at least one page for the speed test")
    if len(out) > MAX_PAGES:
        raise ValueError(f"the speed test takes at most {MAX_PAGES} pages")
    return out


def check_options(
    raw: Any, app_url: str, scope_include: str | None, scope_exclude: str | None
) -> dict[str, Any]:
    """The speed options of a scan with its `pages` checked (check_pages); the other keys
    (strategy, categories) pass through, the worker drops unknown values of those."""
    if not isinstance(raw, dict):
        raise ValueError("speed options must be an object")
    if "pages" not in raw or raw["pages"] is None:
        return {k: v for k, v in raw.items() if k != "pages"}
    return {**raw, "pages": check_pages(raw["pages"], app_url, scope_include, scope_exclude)}
