"""The browser guard of the logged-in visit. On top of the SSRF guard (worker.jobs.guarded_browser)
it makes the visit read-only once signed in: every request that isn't a GET, HEAD or OPTIONS is
refused, and so is every address on the deny-list (worker.jobs.access.rules), redirect targets
included. Requests to the app (its own site, its API origin, or any host the page sends an
Authorization header to) are made here through the SSRF guard, one hop at a time, so each
redirect is checked before it is followed; what came back is kept in memory for the comparison
and never stored. A pasted Authorization value is added here, only for the app's own origin and
its API origin.
Uses: httpx, playwright, core (targets, request_header), worker.jobs (guarded_browser, entities),
worker.jobs.access.rules, app.services.test_accounts (Account).
Used by: worker.jobs.access.visit.
"""

from dataclasses import dataclass, field
from html import escape
from urllib.parse import urljoin, urlsplit

import httpx
from playwright.sync_api import Request, Route

from app.services.test_accounts import Account
from core.bounded_read import read_capped
from core.request_header import ScopedHeader, origin_of
from core.targets import TargetBlocked, guarded_client
from worker.jobs.access.rules import SAFE_METHODS, denied_url
from worker.jobs.entities import is_third_party
from worker.jobs.guarded_browser import FETCH_SKIP, FULFIL_SKIP, MAX_BODY, Guard

SIGN_IN, CRAWL = "sign_in", "crawl"
MAX_HOPS = 5
MAX_SEEN = 400  # answers kept per account; the rest are only counted
MAX_KEEP = 500_000  # bytes of one answer kept in memory for the comparison
MAX_KEPT = 40_000_000  # bytes of all kept answers per account (the box has 4 GB for everything)
# Not copied into the request made for Chromium: httpx picks the encodings it can read, and a
# conditional request would get an empty 304 instead of the answer.
_NOT_SENT = FETCH_SKIP | {"accept-encoding", "if-none-match", "if-modified-since"}
_CREDENTIALS = ("cookie", "authorization")


@dataclass
class Seen:
    """One answer the app gave this account. Body and headers live in memory for this run only."""

    url: str
    status: int
    content_type: str
    document: bool  # the page itself (a navigation), not something the page asked for
    body: bytes = field(repr=False)
    sent: dict[str, str] = field(repr=False)  # the request's headers, names in lower case
    headers: dict[str, str] = field(repr=False)


class AccessGuard(Guard):
    def __init__(
        self,
        allowed_ports: list[int],
        header: ScopedHeader | None,
        *,
        app_url: str,
        app_host: str,
        account: Account,
    ) -> None:
        super().__init__(allowed_ports, header)
        self.app_host = app_host
        self.account = account
        # A form login needs its POST; everything after it only reads.
        self.phase = SIGN_IN if account.method == "form" else CRAWL
        self.seen: list[Seen] = []
        self.uncounted = 0  # answers past MAX_SEEN
        self.refused_methods = 0
        self.refused_urls: set[str] = set()  # deny-list addresses never asked for (path only)
        self.interstitials: set[str] = set()  # addresses answered with a checked redirect
        # origin -> the headers this account's requests carried there (for the replay).
        self.sent_to: dict[str, dict[str, str]] = {}
        self._auth_origins = {origin_of(app_url)} | ({account.api_origin} - {""})
        self._client: httpx.Client | None = None
        self._kept = 0

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def allows(self, url: str) -> bool:
        """The SSRF guard's answer, and "no" to a deny-list address once signed in. The guarded
        proxy asks this for every hop it can see, so a redirect can't reach one either."""
        if self.phase == CRAWL and urlsplit(url).scheme in ("http", "https") and denied_url(url):
            self.refused_urls.add(urlsplit(url).path[:200])
            return False
        return super().allows(url)

    def route(self, route: Route, request: Request) -> None:
        if self.phase == SIGN_IN:
            super().route(route, request)
            return
        method = request.method.upper()
        if method not in SAFE_METHODS:
            self.refused_methods += 1
            route.abort("blockedbyclient")
        elif not self.allows(request.url):
            route.abort("blockedbyclient")
        elif method == "GET" and self._ours(request):
            self._serve(route, request)
        else:
            route.continue_()

    def _ours(self, request: Request) -> bool:
        host = urlsplit(request.url).hostname or ""
        if not is_third_party(host, self.app_host):
            return True
        return origin_of(request.url) in self._auth_origins or "authorization" in request.headers

    def _headers_for(self, url: str, sent: dict[str, str]) -> dict[str, str]:
        """The request's headers for this hop: the pasted Authorization value on the app's own
        origins, and no credentials on a hop to another origin."""
        out = dict(sent)
        if self.account.authorization and origin_of(url) in self._auth_origins:
            out["authorization"] = self.account.authorization
        return out

    def _get(self, url: str, headers: dict[str, str]) -> tuple[httpx.Response, bytes]:
        if self._client is None:
            self._client = guarded_client(
                self.allowed_ports, follow_redirects=False, timeout=20, scoped_header=self.header
            )
        with self._client.stream("GET", url, headers=headers) as r:
            body = read_capped(r, MAX_BODY)
        return r, body

    def _serve(self, route: Route, request: Request) -> None:
        sent = {
            k.lower(): v
            for k, v in request.all_headers().items()
            if k.lower() not in _NOT_SENT and not k.startswith(":")
        }
        url = request.url
        for _ in range(MAX_HOPS + 1):
            headers = self._headers_for(url, sent)
            try:
                r, body = self._get(url, headers)
            except (TargetBlocked, httpx.HTTPError):
                route.abort("failed")
                return
            self.sent_to.setdefault(origin_of(url), {}).update(headers)
            target = urljoin(url, r.headers.get("location", "")) if r.is_redirect else ""
            if not target:
                self.interstitials.discard(url)  # it answers by itself now
                break
            if not self.allows(target):  # the deny-list or the SSRF guard: never followed
                route.abort("blockedbyclient")
                return
            if request.is_navigation_request():
                self._fulfil_redirect(route, r, url, target)
                return
            if origin_of(target) != origin_of(url):
                sent = {k: v for k, v in sent.items() if k not in _CREDENTIALS}
            url = target
        else:
            route.abort("failed")  # a redirect loop
            return
        document = request.is_navigation_request() and request.frame.parent_frame is None
        answer = {k.lower(): v for k, v in r.headers.items()}
        kind = r.headers.get("content-type", "")
        self._keep(Seen(url, r.status_code, kind, document, body, headers, answer))
        route.fulfill(status=r.status_code, headers=_fulfil_headers(r), body=body)

    def _keep(self, seen: Seen) -> None:
        seen.body = seen.body[:MAX_KEEP]
        if len(self.seen) >= MAX_SEEN or self._kept + len(seen.body) > MAX_KEPT:
            self.uncounted += 1
            return
        self._kept += len(seen.body)
        self.seen.append(seen)

    def _fulfil_redirect(self, route: Route, r: httpx.Response, url: str, target: str) -> None:
        """A page's redirect, handed to Chromium as a page that moves on at once: the next hop
        is then a new request that comes back through route(), where a plain redirect would be
        followed unseen. The answer's cookies still reach the browser."""
        self.interstitials.add(url)
        headers = {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"}
        cookies = [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie"]
        if cookies:
            headers["set-cookie"] = "\n".join(cookies)
        page = f'<!doctype html><meta http-equiv="refresh" content="0;url={escape(target)}">'
        route.fulfill(status=200, headers=headers, body=page)


def _fulfil_headers(r: httpx.Response) -> dict[str, str]:
    headers: dict[str, str] = {}
    for k, v in r.headers.multi_items():
        if k.lower() in FULFIL_SKIP:
            continue
        # Playwright takes several Set-Cookie values joined by newlines.
        headers[k] = f"{headers[k]}\n{v}" if k in headers else v
    return headers
