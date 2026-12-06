"""Records, while a page is open, every request it sends to another company and which script sent
it. The sender comes from Chromium's own report (DevTools protocol, Network.requestWillBeSent):
the initiator's call stack, or for a tag in the HTML the document that held it. Image beacons only
carry a stack with async call stacks on, so the debugger domain is enabled for that.
Requests are held in memory (capped) for the visit's analysis and never stored.
Uses: playwright (a CDP session), worker.jobs.entities. Used by: worker.jobs.page_visit,
worker.jobs.consent_visit.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from playwright.sync_api import BrowserContext, Page, Request
from playwright.sync_api import Error as PlaywrightError

from worker.jobs.entities import is_third_party

MAX_REQUESTS = 300  # per page; the rest are only counted
MAX_BODY = 32_000
MAX_URL = 8_000
MAX_CHAIN = 6
ASYNC_DEPTH = 4  # async hops kept in a call stack (an image's load, a timer, a promise)


@dataclass(frozen=True)
class Sent:
    """One outgoing request to another company, as held in memory during the visit."""

    url: str
    method: str
    host: str
    referer: str
    body: bytes
    # Addresses of the scripts behind it, outermost first; the last one made the request. Empty
    # when the page's own HTML or inline code did.
    chain: tuple[str, ...]


def script_address(url: str) -> str:
    """A script's address without its query string (which can carry IDs), cut to a sane length."""
    return url.split("?", 1)[0].split("#", 1)[0][:300]


def _first_script(stack: dict[str, Any] | None) -> str:
    """The nearest frame with an address, looking through the async parents too."""
    while stack:
        for frame in stack.get("callFrames") or []:
            if frame.get("url"):
                return str(frame["url"])
        stack = stack.get("parent")
    return ""


class Capture:
    """Listens on one page. `sent()` gives what it recorded since the last `reset()`."""

    def __init__(self, context: BrowserContext, page: Page, app_host: str) -> None:
        self.app_host = app_host
        self.skipped = 0
        self._requests: list[Request] = []
        # Address -> what started each request for it, in order (the same address can repeat).
        self._initiators: dict[str, deque[str]] = defaultdict(deque)
        self._loaded_by: dict[str, str] = {}  # a script's address -> the script that loaded it
        self._documents: set[str] = set()
        try:
            cdp = context.new_cdp_session(page)
            cdp.send("Network.enable")
            cdp.send("Debugger.enable")
            cdp.send("Debugger.setAsyncCallStackDepth", {"maxDepth": ASYNC_DEPTH})
            cdp.on("Network.requestWillBeSent", self._on_will_be_sent)
        except PlaywrightError:
            pass  # without it every request still shows, sent by "the page"
        page.on("request", self._on_request)

    def _on_will_be_sent(self, event: dict[str, Any]) -> None:
        initiator = event.get("initiator") or {}
        url = str((event.get("request") or {}).get("url", ""))
        if event.get("type") == "Document":
            self._documents.add(script_address(url))
        source = _first_script(initiator.get("stack")) or str(initiator.get("url") or "")
        self._initiators[url].append(source)
        if event.get("type") == "Script" and source:
            self._loaded_by.setdefault(script_address(url), script_address(source))

    def _on_request(self, request: Request) -> None:
        host = urlsplit(request.url).hostname or ""
        if not host or not is_third_party(host, self.app_host):
            return
        if len(self._requests) >= MAX_REQUESTS:
            self.skipped += 1
            return
        self._requests.append(request)

    def reset(self) -> None:
        """Forget what was recorded so far (the consent visits count from the click on)."""
        self._requests.clear()
        self._initiators.clear()

    def _chain(self, source: str) -> tuple[str, ...]:
        chain: list[str] = []
        at = script_address(source)
        while at and at not in self._documents and at not in chain and len(chain) < MAX_CHAIN:
            chain.append(at)
            at = self._loaded_by.get(at, "")
        return tuple(reversed(chain))

    def sent(self) -> list[Sent]:
        out = []
        for request in self._requests:
            waiting = self._initiators.get(request.url)
            source = waiting.popleft() if waiting else ""
            if not source and request.frame.parent_frame is not None:
                # A frame from another site reports to its own DevTools target: name the frame.
                source = request.frame.url
            try:
                body = (request.post_data_buffer or b"")[:MAX_BODY]
            except PlaywrightError:
                body = b""
            out.append(
                Sent(
                    url=request.url[:MAX_URL],
                    method=request.method,
                    host=urlsplit(request.url).hostname or "",
                    referer=request.headers.get("referer", ""),
                    body=body,
                    chain=self._chain(source),
                )
            )
        return out
