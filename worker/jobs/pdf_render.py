"""Renders a report's print page to PDF bytes with Playwright's Chromium (started for this one
render and closed after). The browser is pinned to SecFlash's own web address (core.own_origin):
a route filter refuses every request to another origin, and everything except that one host and
port is sent to a proxy address where nothing listens, so a redirect (which the route filter
never sees), a WebSocket or a stray lookup can't leave either. Service workers are blocked.
The render token rides in the URL's #part, which browsers never send to a server, so it is in no
access log. The page marks itself ready (or failed, with a reason) on <html data-render>.

Uses: playwright, core.own_origin, worker.jobs.guarded_browser (block_web_sockets).
Used by: worker.jobs.report_pdf.
"""

from playwright.sync_api import Request, Route, sync_playwright

from core.own_origin import Origin, render_origin
from worker.jobs.guarded_browser import block_web_sockets

PAGE_PATH = "/render/report"
# Nothing listens here: whatever isn't SecFlash's own address fails to connect.
DEAD_PROXY = "http://127.0.0.1:9"
PAPER = {"a4": "A4", "letter": "Letter"}
LOAD_TIMEOUT_MS = 30_000
READY_TIMEOUT_MS = 90_000
MAX_BYTES = 25_000_000


class RenderFailed(Exception):
    """The page couldn't be turned into a PDF; the message is shown to the person who asked."""


def render_pdf(token: str, paper: str, origin: Origin | None = None) -> bytes:
    """Open the print page with the one-time token and return it as a PDF."""
    origin = origin or render_origin()

    def only_own(route: Route, request: Request) -> None:
        # A data: URL (the logo, inlined fonts) is part of the page itself, not a request out.
        if request.url.startswith("data:") or origin.allows(request.url):
            route.continue_()
        else:
            route.abort("blockedbyclient")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            args=["--disable-dev-shm-usage"],
            # "<-loopback>": the worker's own localhost goes to the dead proxy too.
            proxy={"server": DEAD_PROXY, "bypass": f"<-loopback>,{origin.netloc}"},
        )
        try:
            context = browser.new_context(service_workers="block", accept_downloads=False)
            context.route("**/*", only_own)
            page = context.new_page()
            block_web_sockets(page)
            page.emulate_media(media="print")
            page.goto(
                f"{origin.url}{PAGE_PATH}#{token}",
                wait_until="domcontentloaded",
                timeout=LOAD_TIMEOUT_MS,
            )
            page.wait_for_selector("html[data-render]", state="attached", timeout=READY_TIMEOUT_MS)
            if not origin.allows(page.url):
                raise RenderFailed("The print page moved to another address.")
            root = page.locator("html")
            if root.get_attribute("data-render") != "ready":
                reason = root.get_attribute("data-render-error") or "The print page didn't load."
                raise RenderFailed(reason[:300])
            data = page.pdf(format=PAPER.get(paper, "A4"), print_background=True)
        finally:
            browser.close()
    if len(data) > MAX_BYTES:
        raise RenderFailed("The PDF is too large. Use the JSON or Markdown export for this one.")
    return data
