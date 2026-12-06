"""Discover an app's pages for the page picker: read robots.txt (its Sitemap: lines) and
sitemap.xml, plus the links on the home page (a one-page crawl, for sites with no sitemap), all
through the SSRF guard, and return the paths found on the same host. Read-only, a handful of
GETs, nothing stored. <loc> and href values are pulled with regexes, not an XML/HTML parser, so
a hostile page can't trigger a parser attack.

Uses: core.targets (guarded_client), stdlib re/urllib. Used by: app.routes.apps (POST /discover),
app.services.speed_pages (the New scan page picker).
"""

import re
from urllib.parse import urljoin, urlsplit

import httpx

from core.targets import TargetBlocked, guarded_client

_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_SITEMAP_LINE = re.compile(r"^\s*sitemap:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_MAX_BYTES = 2_000_000  # cap each response we parse
_MAX_SITEMAPS = 10
_MAX_PATHS = 1000
_MAX_LINKS = 200
_HREF = re.compile(r"""<a\s[^>]*?href\s*=\s*["']([^"'#]+)""", re.IGNORECASE)
# Links to files rather than pages: not worth loading as a key page.
_ASSET = re.compile(
    r"\.(?:css|js|mjs|map|json|xml|txt|png|jpe?g|gif|webp|avif|svg|ico|pdf|zip|gz|mp4|webm|"
    r"mp3|woff2?|ttf|eot)$",
    re.IGNORECASE,
)


def _same_host(url: str, host: str) -> bool:
    return (
        bool(re.match(r"https?://", url, re.IGNORECASE))
        and url.split("/")[2].split(":")[0].lower() == host.lower()
    )


def discover_pages(
    url: str,
    host: str,
    allowed_ports: list[int],
    *,
    timeout: float = 10,
    max_sitemaps: int = _MAX_SITEMAPS,
) -> list[tuple[str, str]]:
    """Sorted (path, source) pairs; source is "sitemap" or "links". A path in both is
    "sitemap". A smaller timeout and sitemap count keep a caller that waits on it quick."""
    sitemap = _from_sitemaps(url, host, allowed_ports, timeout, max_sitemaps)
    links = _from_home_links(url, host, allowed_ports, timeout) - sitemap
    found = [(p, "sitemap") for p in sitemap] + [(p, "links") for p in links]
    return sorted(found)[:_MAX_PATHS]


def _from_home_links(url: str, host: str, allowed_ports: list[int], timeout: float) -> set[str]:
    """Paths of same-host <a href> links on the home page, without query strings or assets."""
    base = url.rstrip("/") + "/"
    out: set[str] = set()
    try:
        with guarded_client(allowed_ports, timeout=timeout) as client:
            html = _get_text(client, base)
    except (TargetBlocked, httpx.HTTPError):
        return out
    for href in _HREF.findall(html):
        full = urljoin(base, href.strip())
        if not _same_host(full, host):
            continue
        path = urlsplit(full).path or "/"
        if _ASSET.search(path):
            continue
        out.add(path)
        if len(out) >= _MAX_LINKS:
            break
    return out


def _from_sitemaps(
    url: str, host: str, allowed_ports: list[int], timeout: float, max_sitemaps: int
) -> set[str]:
    base = url.rstrip("/")
    sitemaps = [base + "/sitemap.xml"]
    paths: set[str] = set()
    try:
        with guarded_client(allowed_ports, timeout=timeout) as client:
            robots = _get_text(client, base + "/robots.txt")
            for m in _SITEMAP_LINE.finditer(robots):
                # Only follow sitemaps on the app's own host; a hostile robots.txt must not aim
                # the fetcher at another host (the built-in sitemap.xml is already same-host).
                sm = m.group(1)
                if _same_host(sm, host) and sm not in sitemaps:
                    sitemaps.append(sm)
            for sm in sitemaps[:max_sitemaps]:
                for loc in _LOC.findall(_get_text(client, sm)):
                    if _same_host(loc, host):
                        paths.add("/" + loc.split("/", 3)[3] if loc.count("/") > 2 else "/")
                        if len(paths) >= _MAX_PATHS:
                            break
    except (TargetBlocked, httpx.HTTPError):
        pass
    return paths


def _get_text(client: httpx.Client, url: str) -> str:
    """Fetch a text file, reading at most _MAX_BYTES so a huge sitemap can't exhaust memory on the
    shared box: the body is streamed and we stop once the cap is reached."""
    try:
        with client.stream("GET", url) as r:
            if r.status_code != 200:
                return ""
            chunks: list[bytes] = []
            total = 0
            for chunk in r.iter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total >= _MAX_BYTES:
                    break
    except httpx.HTTPError:
        return ""
    return b"".join(chunks)[:_MAX_BYTES].decode("utf-8", "replace")
