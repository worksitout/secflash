"""Fetches the pages the site content watch looks at: the home page and the app's own listed
pages (app_pages, the ones its reports visit), at most PAGES, each one plain GET through the SSRF
guard with the app's custom header and scan scope. No Chromium: only the HTML the server sends is
read. A page that doesn't answer with an HTML page (no answer, an error status, a firewall's
block page) is left out: a site that is down is the uptime check's business.

Uses: httpx, core (targets, host_block, scope), worker.jobs.app_header,
worker.jobs.site_watch.page. Used by: worker.jobs.site_watch.run.
"""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from app.models import App
from core.host_block import detect_block
from core.scope import split_by_scope
from core.targets import TargetBlocked, get_capped, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.site_watch.page import MAX_HTML, PageFacts, read_page

PAGES = 5  # per app per look, the home page among them
TIMEOUT = 10.0


@dataclass
class Look:
    read: list[PageFacts] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # watched addresses that gave no page


def watched_pages(app: App) -> list[str]:
    """The home page, then the app's listed pages on its own origin, inside the scan scope."""
    home = f"{app.url}/"
    origin = urlsplit(home)
    urls = [home]
    for page in app.pages:
        parts = urlsplit(page.url)
        same = (parts.scheme, parts.netloc.lower()) == (origin.scheme, origin.netloc.lower())
        url = page.url.split("#", 1)[0]
        if same and url not in urls and url.rstrip("/") != home.rstrip("/"):
            urls.append(url)
    return split_by_scope(urls, app.scope_include, app.scope_exclude)[0][:PAGES]


def _fetch(client: httpx.Client, url: str) -> PageFacts | None:
    try:
        r, body = get_capped(client, url, MAX_HTML)
    except (httpx.HTTPError, TargetBlocked):
        return None
    if detect_block(r.status_code, r.headers, body) is not None or not r.is_success:
        return None
    if "html" not in r.headers.get("content-type", "").lower():
        return None
    return read_page(body.decode("utf-8", "replace"), str(r.url), url)


def look_at(app: App) -> Look:
    look = Look()
    with guarded_client(
        app.allowed_ports, timeout=TIMEOUT, scoped_header=header_for(app)
    ) as client:
        for url in watched_pages(app):
            facts = _fetch(client, url)
            if facts is None:
                look.unread.append(url)
            else:
                look.read.append(facts)
    return look
