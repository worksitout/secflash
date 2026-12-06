"""One test account's visit: sign in, then open the app's pages one after another, reading only.
Pages come from the app's key pages, the page the login landed on and the links found on the way
(same origin, inside the scan scope, never a deny-list address or a link whose text says log out,
delete, pay...). Nothing is clicked. Bounded by a page cap and a time cap per account.
What the app answered is collected by the guard (worker.jobs.access.guard) and stays in memory.
Uses: playwright, core (host_block, request_header, targets), worker.jobs (guarded_browser,
visit_block, data_map), worker.jobs.access (guard, rules, signin).
Used by: worker.jobs.access.run.
"""

import contextlib
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page

from app.services.test_accounts import Account
from core.host_block import visit_block
from core.request_header import ScopedHeader, origin_of
from worker.jobs.access.guard import CRAWL, MAX_HOPS, AccessGuard, Seen
from worker.jobs.access.rules import denied, denied_url, template
from worker.jobs.access.signin import SignInBlocked, SignInFailed, sign_in
from worker.jobs.data_map.analyse import Sighting, analyse
from worker.jobs.data_map.capture import Capture
from worker.jobs.data_map.known import Known
from worker.jobs.guarded_browser import block_web_sockets, guarded_context
from worker.jobs.visit_block import BODY_BYTES, as_data

MAX_PAGES = 25  # per account
MAX_SECONDS = 180.0  # per account, sign-in not counted
PER_TEMPLATE = 3  # /orders/1, /orders/2, /orders/3: enough of one kind of page
PAGE_MS = 20_000
SETTLE_MS = 5_000
MAX_LINKS = 300
LINKS_JS = f"""() => Array.from(document.querySelectorAll('a[href]')).slice(0, {MAX_LINKS}).map(
  (a) => [a.href, (a.innerText || a.getAttribute('aria-label') || a.title || '').slice(0, 80)]
)"""
SCRIPTS_JS = "() => Array.from(document.scripts).map((s) => s.src).filter(Boolean)"


@dataclass
class AccountVisit:
    """What one account's visit brought back. Answers, cookies and headers are for this run's
    comparison only and are never stored."""

    account: Account
    signed_in: bool = False
    failure: str = ""  # why sign-in failed, in plain words
    block: dict[str, Any] | None = None  # the firewall answered instead of the site
    pages: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    blocked_pages: int = 0
    capped: bool = False  # pages were left when a cap was reached
    seconds: float = 0.0
    seen: list[Seen] = field(default_factory=list, repr=False)
    uncounted: int = 0
    refused_methods: int = 0
    refused_urls: list[str] = field(default_factory=list)
    cookies: list[dict[str, Any]] = field(default_factory=list, repr=False)
    sent_to: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    sightings: list[Sighting] = field(default_factory=list)
    host_ips: dict[str, str] = field(default_factory=dict)


def _settle(page: Page, guard: AccessGuard) -> None:
    """Wait out the checked redirects (the guard answers a page's redirect with a page that
    moves on) and then the page's own requests."""
    for _ in range(MAX_HOPS + 1):
        here = page.url
        if here.split("#", 1)[0] not in guard.interstitials:
            break

        def moved(url: str, here: str = here) -> bool:
            return url != here

        try:
            page.wait_for_url(moved, timeout=PAGE_MS, wait_until="load")
        except PlaywrightError:
            break
    with contextlib.suppress(PlaywrightError):  # a page that keeps talking is still read
        page.wait_for_load_state("networkidle", timeout=SETTLE_MS)


def _firewall(page: Page, guard: AccessGuard) -> dict[str, Any] | None:
    """The block, when the page just opened is the firewall's and not the app's. Its answer is
    taken out of what the app is said to have answered."""
    doc = next((s for s in reversed(guard.seen) if s.document), None)
    if doc is None:
        return None
    try:
        scripts = page.evaluate(SCRIPTS_JS)
    except PlaywrightError:
        scripts = []
    block = visit_block(doc.status, doc.headers, doc.body[:BODY_BYTES], scripts)
    if block is None:
        return None
    guard.seen.remove(doc)
    return as_data(block, doc.url, doc.status)


def _links(page: Page, origin: str) -> list[str]:
    try:
        found = page.evaluate(LINKS_JS)
    except PlaywrightError:
        return []
    out = []
    for href, text in found:
        url = str(href).split("#", 1)[0]
        if urlsplit(url).scheme not in ("http", "https") or origin_of(url) != origin:
            continue
        if denied_url(url) or denied(str(text)):
            continue  # a link that says "Log out" is never followed, whatever its address
        out.append(url)
    return out


def _crawl(
    page: Page,
    guard: AccessGuard,
    capture: Capture,
    out: AccountVisit,
    starts: list[str],
    in_scope: Callable[[str], bool],
    known: list[Known],
    app_host: str,
) -> None:
    origin = origin_of(starts[-1])
    queue = deque(dict.fromkeys(u.split("#", 1)[0] for u in starts))
    done: set[str] = set()
    kinds: Counter[str] = Counter()
    deadline = time.monotonic() + MAX_SECONDS
    while queue:
        if len(out.pages) >= MAX_PAGES or time.monotonic() >= deadline:
            out.capped = True
            break
        url = queue.popleft()
        kind = template(url)
        if url in done or origin_of(url) != origin or denied_url(url) or not in_scope(url):
            continue
        if kinds[kind] >= PER_TEMPLATE:
            continue
        done.add(url)
        kinds[kind] += 1
        capture.reset()
        try:
            page.goto(url, wait_until="load", timeout=PAGE_MS)
        except PlaywrightError:
            # A download, or an address the guard refused: what was answered is still kept.
            out.errors.append(f"{urlsplit(url).path[:200]}: didn't open as a page")
            continue
        _settle(page, guard)
        block = _firewall(page, guard)
        if block is not None:
            out.blocked_pages += 1
            out.block = out.block or block
            continue
        out.pages.append(url)
        queue.extend(_links(page, origin))
        out.sightings += analyse(
            capture.sent(),
            page_url=page.url,
            phase="before",
            app_host=app_host,
            known=known,
            cookies=page.context.cookies(),
        )


def visit_as(
    account: Account,
    *,
    app_url: str,
    app_host: str,
    allowed_ports: list[int],
    header: ScopedHeader | None,
    pages: list[str],
    in_scope: Callable[[str], bool],
    known: list[Known],
) -> AccountVisit:
    """Sign in as one account and read the app's pages. Chromium starts here and stops when
    this returns."""
    guard = AccessGuard(allowed_ports, header, app_url=app_url, app_host=app_host, account=account)
    out = AccountVisit(account)
    started = time.monotonic()
    try:
        with guarded_context(guard) as context:
            page = context.new_page()
            block_web_sockets(page)
            capture = Capture(context, page, app_host)
            try:
                sign_in(page, account, app_url, lambda: setattr(guard, "phase", CRAWL))
            except SignInFailed as exc:
                out.failure = str(exc)
                return out
            except SignInBlocked as exc:
                out.block = exc.block
                return out
            landed = page.url if account.method == "form" else ""
            guard.phase = CRAWL  # from here on the visit only reads
            out.signed_in = True
            starts = [u for u in (landed, *pages, app_url + "/") if u.startswith("http")]
            _crawl(page, guard, capture, out, starts, in_scope, known, app_host)
            out.cookies = [dict(c) for c in context.cookies()]
    finally:
        guard.close()
        out.seen = guard.seen
        out.uncounted = guard.uncounted
        out.refused_methods = guard.refused_methods
        out.refused_urls = sorted(guard.refused_urls)
        out.sent_to = guard.sent_to
        out.host_ips = dict(guard.ips)
        out.seconds = round(time.monotonic() - started, 1)
    if out.signed_in and not out.pages and out.block is None:
        out.failure = "no page of the app opened after signing in"
        out.signed_in = False
    return out
