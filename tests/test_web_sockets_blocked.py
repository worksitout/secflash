"""Tests for worker.jobs.guarded_browser.block_web_sockets: a page that opens a WebSocket gets no
connection to the server, and the visit doesn't hang. Closing the socket from inside the route's
handler (the old code) made Playwright wait on its own event loop forever at full CPU, which stalled
the logged-in visit on a live site for hours. A real Chromium against a local page, no network.
Uses: playwright, worker.jobs.guarded_browser. Used by: pytest.
"""

import http.server
import socketserver
import threading
from collections.abc import Iterator

import pytest
from playwright.sync_api import sync_playwright

from worker.jobs.guarded_browser import block_web_sockets


class _Site(http.server.BaseHTTPRequestHandler):
    upgrades = 0
    page = (
        b"<p>live</p><script>window.s = new WebSocket('ws://' + location.host + '/live')</script>"
    )

    def do_GET(self) -> None:  # noqa: N802
        if self.headers.get("upgrade"):
            type(self).upgrades += 1
            self.send_response(400)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.end_headers()
        self.wfile.write(self.page)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def site() -> Iterator[str]:
    _Site.upgrades = 0
    server = socketserver.TCPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def test_a_page_with_a_web_socket_is_read_without_hanging_or_connecting(site: str) -> None:
    result: dict[str, object] = {}

    def visit() -> None:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            page = browser.new_page()
            block_web_sockets(page)
            page.goto(site, timeout=15_000)
            page.wait_for_timeout(500)
            result["text"] = page.inner_text("p", timeout=5_000)
            browser.close()

    runner = threading.Thread(target=visit, daemon=True)
    runner.start()
    runner.join(60)
    assert not runner.is_alive(), "the visit hung on the page's WebSocket"
    assert result["text"] == "live"
    assert _Site.upgrades == 0  # nothing reached the server
