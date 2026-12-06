"""Turns one page's recorded requests into sightings: a kind of data, where it went, which script
sent it and how we know. Three passes per request: the known-value search (Proven), the tool's
decoder when one knows the request (Seen), and the generic look every request gets (Seen): the
IP address, the page address, a visitor ID from a cookie, an email-shaped text.
A request no decoder knows is still looked at. Values are dropped here.
Uses: worker.jobs.data_map (capture, decode, kinds, known, tools), worker.jobs.entities.
Used by: worker.jobs.page_visit, worker.jobs.consent_visit.
"""

import gzip
import io
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from worker.jobs.data_map import kinds
from worker.jobs.data_map.capture import Sent
from worker.jobs.data_map.decode import MAX_UNPACKED, decode, google_consent, tool_for_request
from worker.jobs.data_map.known import Known
from worker.jobs.data_map.tools import TOOLS
from worker.jobs.entities import is_third_party, site_key

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.([A-Za-z]{2,})")
FILE_ENDINGS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "js", "css", "woff", "woff2"}
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
YEAR_RE = re.compile(r"(19|20)\d\d")
ID_PARAMS = {"id", "uid", "user", "user_id", "userid", "customer", "account", "member", "email"}
MIN_COOKIE_VALUE = 8  # shorter values are settings ("dark", "yes"), not IDs
MAX_COOKIES = 40


@dataclass(frozen=True)
class Sighting:
    kind: str
    form: str  # plain, url_encoded, base64, sha256, sha1, md5, hashed; "" when it has none
    proof: str  # "proven" or "seen"
    where: str  # the tool's field name, a cookie's name, or address / referer / body
    host: str
    chain: tuple[str, ...]
    tool: str  # id of the tool whose request this is, "" when none knows it
    page: str
    phase: str
    consent: tuple[tuple[str, str], ...] = ()  # Google's consent state in the request


def has_email(text: str) -> bool:
    return any(m.group(1).lower() not in FILE_ENDINGS for m in EMAIL_RE.finditer(text))


def carries_id(url: str) -> bool:
    """Does a page address hold something that points at one person: a numeric ID, a UUID, a
    long hex token, an email, or a query field named like an ID?"""
    parts = urlsplit(unquote_plus(url))
    for segment in parts.path.split("/"):
        if segment.isdigit() and len(segment) >= 4 and not YEAR_RE.fullmatch(segment):
            return True
        if UUID_RE.fullmatch(segment) or re.fullmatch(r"[0-9a-f]{16,}", segment, re.I):
            return True
    if has_email(parts.path + "?" + parts.query):
        return True
    return any(k.lower() in ID_PARAMS and v for k, v in parse_qsl(parts.query))


def _body_text(body: bytes) -> str:
    if body[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
                body = packed.read(MAX_UNPACKED)
        except (OSError, EOFError):
            return ""
    return body.decode("utf-8", "ignore")


def analyse(
    sent: list[Sent],
    *,
    page_url: str,
    phase: str,
    app_host: str,
    known: list[Known],
    cookies: Sequence[Mapping[str, Any]],
) -> list[Sighting]:
    """Every kind of data seen leaving for another company in these requests."""
    own = [
        (str(c.get("name", "")), str(c.get("value", "")))
        for c in cookies[:MAX_COOKIES]
        if not is_third_party(str(c.get("domain", "")).lstrip("."), app_host)
        and len(str(c.get("value", ""))) >= MIN_COOKIE_VALUE
    ]
    cookie_sites = {site_key(str(c.get("domain", "")).lstrip(".")) for c in cookies}
    page = page_url.split("#", 1)[0]
    out: list[Sighting] = []
    for request in sent:
        tool = tool_for_request(TOOLS, request.url)
        consent = google_consent(tool, request.url, request.body) if tool else None
        make = partial(
            Sighting,
            host=request.host,
            chain=request.chain,
            tool=tool.id if tool else "",
            page=page_url,
            phase=phase,
            consent=tuple(sorted(consent.items())) if consent else (),
        )

        def seen(kind: str, where: str, form: str = "", make: Any = make) -> None:
            out.append(make(kind=kind, form=form, proof="seen", where=where))

        surfaces = {
            "address": request.url,
            "referer": request.referer,
            "body": _body_text(request.body),
        }
        plain = {name: unquote_plus(text) for name, text in surfaces.items()}
        seen(kinds.IP, "request")
        for value in known:
            for name, text in surfaces.items():
                form = value.found_in(text)
                if form:
                    out.append(make(kind=value.kind, form=form, proof="proven", where=name))
        decoded = decode(tool, request.url, request.body) if tool else []
        for found in decoded:
            seen(found.kind, found.field, found.form)
        addresses = [d.value for d in decoded if d.kind == kinds.PAGE_ADDRESS]
        for name in ("address", "body"):
            if page in plain[name]:
                seen(kinds.PAGE_ADDRESS, name)
                addresses.append(page)
            if has_email(plain[name]) and not any(k.plain in plain[name].lower() for k in known):
                seen(kinds.EMAIL, name, "plain")
            for cookie, cookie_value in own:
                if cookie_value in plain[name]:
                    seen(kinds.VISITOR_ID, f"cookie {cookie}")
        if urlsplit(request.referer).path not in ("", "/"):
            seen(kinds.PAGE_ADDRESS, "referer")
            addresses.append(request.referer)
        if any(carries_id(a) for a in addresses):
            seen(kinds.PAGE_ADDRESS_ID, "address")
        if site_key(request.host) in cookie_sites:
            seen(kinds.OWN_COOKIE, "cookie")
    return out
