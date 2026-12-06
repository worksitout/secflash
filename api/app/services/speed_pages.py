"""The page list of the New scan pop-up's Speed section: the app's saved pages first, then the
pages found from its sitemap and home-page links (app.services.discover, through the SSRF
guard, a short time budget), without pages outside the scan scope, files or repeats. Legal pages
are marked so the picker leaves them unticked. At most core.speed_pages.MAX_PAGES are offered;
`total` says how many were found.

Uses: app.services.discover, core.scope, core.speed_pages, app.models.App.
Used by: app.routes.speed.
"""

import re
from typing import Any

from app.models import App
from app.services.discover import discover_pages
from core.scope import split_by_scope
from core.speed_pages import MAX_PAGES, is_legal

# A short budget: the person is waiting in the pop-up.
DISCOVER_TIMEOUT = 5.0
DISCOVER_SITEMAPS = 3
# Sitemap indexes list other sitemaps as <loc>; those aren't pages.
_NOT_PAGE = re.compile(r"\.(?:xml|xml\.gz|txt|json|rss|atom)$", re.IGNORECASE)


def _rank(path: str) -> tuple[int, int, str]:
    """Shallow, short paths first: top-level pages are the ones people land on."""
    return (path.rstrip("/").count("/"), len(path), path)


def speed_page_options(app: App) -> dict[str, Any]:
    if not app.url or not app.host:  # a repo-only app: no pages to measure
        return {"pages": [], "total": 0, "max": MAX_PAGES, "out_of_scope": 0}
    url, host = app.url, app.host
    base = url.rstrip("/")
    home = base + "/"
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(url: str, label: str, source: str) -> None:
        if url in seen:
            return
        seen.add(url)
        rows.append({"url": url, "label": label, "source": source})

    for p in app.pages:
        add(p.url, p.label, "saved")
    if not app.pages:
        add(home, "Home", "home")
    found = discover_pages(
        url,
        host,
        list(app.allowed_ports or []),
        timeout=DISCOVER_TIMEOUT,
        max_sitemaps=DISCOVER_SITEMAPS,
    )
    paths = [p for p, _ in found if not _NOT_PAGE.search(p)]
    source = dict(found)
    # Legal pages last among the found ones, so the cap cuts them before real pages.
    paths.sort(key=lambda p: (is_legal(base + p), _rank(p)))
    for path in paths:
        add(home if path == "/" else base + path, "", source[path])
    in_scope, out = split_by_scope([r["url"] for r in rows], app.scope_include, app.scope_exclude)
    keep = set(in_scope)
    rows = [r for r in rows if r["url"] in keep]
    for r in rows:
        r["legal"] = is_legal(r["url"], r["label"])
    return {
        "pages": rows[:MAX_PAGES],
        "total": len(rows),
        "max": MAX_PAGES,
        "out_of_scope": len(out),
    }
