"""Chromium behind the SSRF guard, for the page visit and its consent visits: a route filter plus a
guarded proxy for all of the browser's traffic, service workers blocked. The browser starts here
and stops when the block ends. The app's custom request header goes only to the app's own origin.
Uses: playwright, httpx, core (targets, request_header), worker.jobs.guard_proxy.
Used by: worker.jobs.page_visit, worker.jobs.consent_visit, worker.jobs.access.visit,
worker.jobs.pdf_render (block_web_sockets).
"""

from collections.abc import Iterator
from contextlib import contextmanager

import httpx
from playwright.sync_api import (
    BrowserContext,
    Page,
    Request,
    Route,
    WebSocketRoute,
    sync_playwright,
)

from core.bounded_read import read_capped
from core.request_header import ScopedHeader
from core.targets import TargetBlocked, guarded_client
from worker.jobs.guard_proxy import GuardProxy, HostGuard

MAX_BODY = 20_000_000  # like the guard proxy's cap
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) SecFlash/0.1 Chrome"
# Request headers Chromium manages itself; never copied into a request made for it.
FETCH_SKIP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "te"}
# Response headers that no longer fit a body httpx already decoded and read in full.
FULFIL_SKIP = {"content-encoding", "content-length", "transfer-encoding", "connection"}


class Guard(HostGuard):
    """HostGuard plus Playwright's route filter. With the app's custom request header
    (core.request_header), a request to the app's own origin is made here, through the SSRF
    guard with the header, without following redirects, and handed to Chromium as the answer:
    Chromium then follows a redirect as a new request of its own, which never carries the header.
    (Playwright's own header override would carry it along every redirect, to any host.)"""

    def __init__(self, allowed_ports: list[int], header: ScopedHeader | None = None) -> None:
        super().__init__(allowed_ports)
        self.header = header

    def route(self, route: Route, request: Request) -> None:
        # Playwright calls this only for the first URL of a redirect chain; later hops are
        # checked by the GuardProxy that all of Chromium's traffic goes through.
        if not self.allows(request.url):
            route.abort("blockedbyclient")
        elif self.header is not None and self.header.applies(request.url):
            self._fetch_with_header(route, request)
        else:
            route.continue_()

    def _fetch_with_header(self, route: Route, request: Request) -> None:
        assert self.header is not None
        # all_headers: what Chromium would send, its cookies for the app included.
        sent = {k: v for k, v in request.all_headers().items() if k.lower() not in FETCH_SKIP}
        body = bytearray()
        try:
            with (
                guarded_client(
                    self.allowed_ports,
                    follow_redirects=False,
                    timeout=20,
                    scoped_header=self.header,
                ) as client,
                client.stream(
                    request.method, request.url, headers=sent, content=request.post_data_buffer
                ) as r,
            ):
                body += read_capped(r, MAX_BODY)
        except (TargetBlocked, httpx.HTTPError):
            route.abort("failed")
            return
        headers: dict[str, str] = {}
        for k, v in r.headers.multi_items():
            if k.lower() in FULFIL_SKIP:
                continue
            # Playwright takes several Set-Cookie values joined by newlines.
            headers[k] = f"{headers[k]}\n{v}" if k in headers else v
        route.fulfill(status=r.status_code, headers=headers, body=bytes(body[:MAX_BODY]))


def _hold(ws: WebSocketRoute) -> None:
    """Never connect: the page's socket stays open with nothing behind it."""


def block_web_sockets(page: Page) -> None:
    """No WebSocket from the page reaches any server: a route that never calls connect_to_server
    keeps the socket in the browser with nothing behind it. The handler must not call ws.close():
    Playwright runs a WebSocket route's handler on its own event loop, so a sync call from there
    waits on that loop forever at full CPU (it hung the logged-in visit for hours)."""
    page.route_web_socket("**", _hold)


@contextmanager
def guarded_context(guard: Guard) -> Iterator[BrowserContext]:
    """A fresh browser and context whose every request passes the guard."""
    with GuardProxy(guard.allows, guard.allowed_ports) as proxy, sync_playwright() as p:
        browser = p.chromium.launch(
            args=["--disable-dev-shm-usage"],
            # "<-loopback>" sends localhost through the proxy too (Chromium skips it otherwise).
            proxy={"server": proxy.server, "bypass": "<-loopback>"},
        )
        try:
            context = browser.new_context(
                service_workers="block",
                ignore_https_errors=False,
                user_agent=USER_AGENT,
            )
            context.route("**/*", guard.route)
            yield context
            context.close()
        finally:
            browser.close()
