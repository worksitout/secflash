"""The scripts a page's HTML names, for the drift check: every <script src> as a full address, and
an address's "slot": the same address with the parts that look like a build hash masked, so
main-3f2a1b9c.js and main-77c0de41.js are one file that changed, not one gone and one new.
Only the HTML is read, so a script another script adds at run time isn't seen here.

Uses: the standard library. Used by: worker.jobs.drift (read, compare).
"""

import contextlib
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_HTML = 2_000_000
MAX_SCRIPTS = 200
MASK = "*"
_TOKEN = re.compile(r"[A-Za-z0-9]{8,}")


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base = ""
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag == "base" and a.get("href") and not self.base:
            self.base = a["href"]
        elif tag == "script" and a.get("src"):
            self.srcs.append(a["src"])


def script_urls(html: str, page_url: str) -> list[str]:
    """The http(s) addresses of the page's scripts, in page order, each once, without fragments."""
    reader = _Scripts()
    with contextlib.suppress(AssertionError, ValueError):
        reader.feed(html[:MAX_HTML])  # if html.parser gives up part-way, keep what it read
    base = urljoin(page_url, reader.base)
    out: list[str] = []
    for src in reader.srcs:
        url = urljoin(base, src).split("#", 1)[0]
        if urlsplit(url).scheme in ("http", "https") and url not in out:
            out.append(url)
    return out[:MAX_SCRIPTS]


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _hashy(token: str) -> bool:
    """A build hash, version stamp or random id: hex or digits, a long mix of letters and digits,
    or a short one that also mixes upper and lower case. Words like "bootstrap5" stay."""
    digit = any(c.isdigit() for c in token)
    if not digit:
        return False
    if all(c in "0123456789abcdefABCDEF" for c in token) or len(token) >= 16:
        return True
    return any(c.isupper() for c in token) and any(c.islower() for c in token)


def slot(url: str) -> str:
    """The address with hash-like parts masked. The host is kept as it is."""
    parts = urlsplit(url)
    rest = parts.path + (f"?{parts.query}" if parts.query else "")
    masked = _TOKEN.sub(lambda m: MASK if _hashy(m.group()) else m.group(), rest)
    return f"{parts.scheme}://{parts.netloc.lower()}{masked}"


def has_hashed_name(url: str) -> bool:
    """Whether the address itself changes when the file does (a hashed bundle name)."""
    return MASK in slot(url).split("://", 1)[1]
