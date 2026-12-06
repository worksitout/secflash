"""The cross-account check: asks again, with GET only, for the addresses account A fetched that
look like A's own. Each is asked as A (is the answer stable?), as account B and with no session,
through the SSRF guard pinned to the hosts A's visit already reached, never following a redirect
and never touching a deny-list address or another company's API (own_host). At most
MAX_ADDRESSES addresses, two requests a second.

A request "as B" carries B's own cookies and B's own Authorization value for that host. Of A's
other request headers only the plain ones (Accept, Supabase's public apikey...) are copied; any
other header is sent with B's own value or not at all, so a per-user header of A's never makes
B's request A's.
Uses: httpx, core (targets, request_header), worker.cancel, worker.jobs (entities, data_map),
worker.jobs.access (body, guard, rules, verdict, visit). Used by: worker.jobs.access.run.
"""

import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.bounded_read import read_capped
from core.request_header import ScopedHeader, origin_of
from core.targets import TargetBlocked, guarded_client
from worker import cancel
from worker.jobs.access import body as bodies
from worker.jobs.access.guard import MAX_KEEP, Seen
from worker.jobs.access.rules import denied_url, specific
from worker.jobs.access.verdict import (
    NOT_ASKED,
    SHARED,
    UNSTABLE,
    Asked,
    Candidate,
    Verdict,
    has_equivalent,
    judge,
)
from worker.jobs.access.visit import AccountVisit
from worker.jobs.data_map.known import Known
from worker.jobs.entities import is_third_party

MAX_ADDRESSES = 200
PAUSE = 0.5  # seconds between requests
# Request headers that say nothing about who asks. Supabase's apikey is the project's public key.
PLAIN_HEADERS = frozenset(
    {"accept", "accept-language", "user-agent", "referer", "origin", "x-requested-with", "apikey"}
    | {"x-client-info", "accept-profile", "content-profile", "prefer", "range"}
)
_CREDENTIALS = ("cookie", "authorization")


def candidates(
    a: AccountVisit, own: list[str], in_scope: Callable[[str], bool] = lambda url: True
) -> list[Candidate]:
    """A's answers that hold data and whose address looks like A's own, each address once.
    Never a deny-list address or one outside the app's scan scope."""
    out: dict[str, Candidate] = {}
    for seen in a.seen:
        if seen.url in out or not 200 <= seen.status < 300 or denied_url(seen.url):
            continue
        if not in_scope(seen.url):
            continue
        if not bodies.is_data(seen.content_type, urlsplit(seen.url).path, seen.body):
            continue
        why = specific(seen.url, own)
        if why:
            out[seen.url] = Candidate(seen, why)
    return list(out.values())


def own_host(url: str, app_host: str, api_origins: set[str]) -> bool:
    """Is this address the app's own: its site, an API address an admin gave for a test
    account, or a Supabase project? Another company's API (payments, search, chat) is never
    asked again, whatever the app's pages sent it."""
    host = (urlsplit(url).hostname or "").lower()
    if not is_third_party(host, app_host) or origin_of(url) in api_origins:
        return True
    return host.endswith(".supabase.co")


def cookie_header(cookies: list[dict[str, Any]], url: str) -> str:
    """The Cookie header a browser holding these cookies would send to this address."""
    parts = urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path or "/"
    sent = []
    for c in cookies:
        domain = str(c.get("domain", "")).lower()
        on_host = host == domain.lstrip(".") or (domain.startswith(".") and host.endswith(domain))
        if not on_host or (c.get("secure") and parts.scheme != "https"):
            continue
        base = str(c.get("path") or "/")
        if path == base or path.startswith(base.rstrip("/") + "/"):
            sent.append(f"{c.get('name')}={c.get('value')}")
    return "; ".join(sent)


def headers_as(visit: AccountVisit | None, url: str, base: Mapping[str, str]) -> dict[str, str]:
    """The headers of a request for this address made as one account (None: as nobody)."""
    own = visit.sent_to.get(origin_of(url), {}) if visit is not None else {}
    out = {}
    for name, value in base.items():
        if name in _CREDENTIALS:
            continue
        if name in PLAIN_HEADERS:
            out[name] = value
        elif name in own:
            out[name] = own[name]  # a header of the app's own: this account's value of it
    if visit is None:
        return out
    # Only the kinds of credential A's request carried, each with this account's own value.
    cookie = cookie_header(visit.cookies, url) if "cookie" in base else ""
    if cookie:
        out["cookie"] = cookie
    if "authorization" in base and own.get("authorization"):
        out["authorization"] = own["authorization"]
    return out


def can_ask_as(visit: AccountVisit, seen: Seen) -> bool:
    """Has this account a session where A's request carried one? Without it a request "as B"
    would be a request as nobody."""
    headers = headers_as(visit, seen.url, seen.sent)
    return all(kind in headers for kind in _CREDENTIALS if kind in seen.sent)


def _ask(client: httpx.Client, url: str, headers: dict[str, str]) -> Asked:
    time.sleep(PAUSE)
    try:
        with client.stream("GET", url, headers=headers) as r:
            body = read_capped(r, MAX_KEEP)
    except (TargetBlocked, httpx.HTTPError):
        return Asked(None)
    return Asked(r.status_code, body)


def replay(
    a: AccountVisit,
    b: AccountVisit,
    *,
    a_markers: list[Known],
    own: list[str],
    allowed_ports: list[int],
    header: ScopedHeader | None,
    app_host: str,
    in_scope: Callable[[str], bool] = lambda url: True,
) -> list[Verdict]:
    """One verdict per address of A's that looks like A's own."""
    found = candidates(a, own, in_scope)
    b_urls = {s.url for s in b.seen if 200 <= s.status < 300}
    hosts = {urlsplit(c.seen.url).hostname or "" for c in found}
    apis = {a.account.api_origin, b.account.api_origin} - {""}
    out: list[Verdict] = []
    asked = 0
    with guarded_client(
        allowed_ports, follow_redirects=False, timeout=20, only_hosts=hosts, scoped_header=header
    ) as client:
        for cand in found:
            cancel.check()
            url, sent = cand.seen.url, cand.seen.sent
            if url in b_urls:
                out.append(Verdict(cand, SHARED))  # B's own pages use it: shared by design
                continue
            if asked >= MAX_ADDRESSES or not own_host(url, app_host, apis):
                out.append(Verdict(cand, NOT_ASKED))
                continue
            asked += 1
            again = _ask(client, url, headers_as(a, url, sent))
            if not again.ok or not bodies.same(cand.seen.body, again.body, cand.seen.content_type):
                out.append(Verdict(cand, UNSTABLE))  # nothing to compare B's answer with
                continue
            as_b = _ask(client, url, headers_as(b, url, sent)) if can_ask_as(b, cand.seen) else None
            as_nobody = _ask(client, url, headers_as(None, url, sent))
            out.append(
                judge(
                    cand,
                    again,
                    as_b,
                    as_nobody,
                    a_markers=a_markers,
                    equivalent=has_equivalent(cand, a.seen, b.seen),
                )
            )
    return out
