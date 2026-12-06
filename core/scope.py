"""Scan scope: an app's include/exclude path patterns decide which URLs a crawl or scanner may
touch. Patterns are path globs, one per line. Empty include means the whole app; an exclude
always wins over an include.

Taking a path out of scope never closes its issues: a check that no longer looks there can't tell
whether they were fixed (not seen is not fixed), so they stay as they were until a scan looks again
or a person closes them. Every check that follows the scope keeps them open the same way.

Uses: fnmatch, urllib (stdlib only). Used by: app.services.app_update (validate + persist), and the
worker scanners that load key pages or crawl (to keep out of the paths the owner excluded, and
to keep the issues there open).
"""

from collections.abc import Callable
from fnmatch import fnmatchcase
from urllib.parse import urlsplit


def parse_patterns(text: str | None) -> list[str]:
    """Split a textarea into patterns: one per line or comma. Blank lines and # comments drop."""
    if not text:
        return []
    out: list[str] = []
    for raw in text.replace(",", "\n").splitlines():
        p = raw.strip()
        if p and not p.startswith("#"):
            out.append(p)
    return out


def _matches(path: str, pattern: str) -> bool:
    """A path glob, matched case-sensitively (URL paths are, and so is the Linux server). `/admin`
    (or `/admin/`) also covers everything under it, so a section can be named without a trailing
    wildcard. `/` on its own stays the home page only, not the whole site."""
    pat = pattern.rstrip("/") or "/"
    if fnmatchcase(path, pat):
        return True
    return pat != "/" and not pat.endswith("*") and fnmatchcase(path, pat + "/*")


def in_scope(url: str, include: list[str], exclude: list[str]) -> bool:
    """True if `url` may be scanned: not matched by any exclude, and (if include is non-empty)
    matched by some include. Matching is on the URL path only."""
    path = urlsplit(url).path or "/"
    if any(_matches(path, p) for p in exclude):
        return False
    return not include or any(_matches(path, p) for p in include)


def split_by_scope(
    urls: list[str], include_text: str | None, exclude_text: str | None
) -> tuple[list[str], list[str]]:
    """Split URLs into (in scope, out of scope) using an app's stored include/exclude text."""
    inc, excl = parse_patterns(include_text), parse_patterns(exclude_text)
    keep = [u for u in urls if in_scope(u, inc, excl)]
    return keep, [u for u in urls if u not in keep]


def outside_scope(include_text: str | None, exclude_text: str | None) -> Callable[[str], bool]:
    """A test for finding locations the app's stored scope leaves out, for a check's keep_open:
    an open issue at such a URL stays open when the check doesn't see it. Locations that aren't
    URLs (an API operation, a file path) are never outside."""
    inc, excl = parse_patterns(include_text), parse_patterns(exclude_text)

    def outside(location: str) -> bool:
        if not (inc or excl) or not location.startswith(("http://", "https://")):
            return False
        return not in_scope(location, inc, excl)

    return outside
