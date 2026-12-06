"""Reads what the drift check compares, for one app: DNS records (the DNS check's lookup), the
certificate (the TLS check's reader), and the home page's security headers and scripts over plain
HTTP through the SSRF guard, with the app's custom header and scan scope. At most REQUESTS requests
reach the app: the home page (redirects count) and then the app's own scripts, hashed as they
stream. Third-party scripts are listed by address and never downloaded. A part that can't be read
(a failed lookup, no answer, a firewall's block page, an error status) is left out and noted.

Uses: httpx, core (targets, host_block, scope, uptime), worker.jobs (dns_hygiene, tls, app_header,
attack_surface, js_cache), worker.jobs.drift.scripts. Used by: worker.jobs.drift.run.
"""

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.models import App
from core.bounded_read import MAX_SECONDS, never_ends
from core.host_block import detect_block
from core.scope import split_by_scope
from core.targets import TargetBlocked, get_capped, guarded_client
from core.uptime import has_domain
from worker.jobs.app_header import header_for
from worker.jobs.attack_surface import _root_domain
from worker.jobs.dns_hygiene import dns_lookup
from worker.jobs.drift.scripts import MAX_HTML, has_hashed_name, host_of, script_urls
from worker.jobs.js_cache import MAX_JS_BYTES
from worker.jobs.tls import fetch_certificate

REQUESTS = 5  # per app per look, so a watch stays a trickle of traffic
TIMEOUT = 10.0
HOST_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT")
ADDRESS_TYPES = ("A", "AAAA", "CNAME")
# After this many failed lookups the resolver is taken as down: the rest aren't waited for.
MAX_FAILED_LOOKUPS = 2
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
)
MAX_HEADER = 2000
MAX_WHY = 200
_NONCE = re.compile(r"'nonce-[^']+'")  # new on every response by design


@dataclass
class Reading:
    """One look. A part that wasn't read is missing (dns: that record type), never empty."""

    dns: dict[str, list[str]] = field(default_factory=dict)
    certificate: dict[str, Any] | None = None
    headers: dict[str, str] | None = None
    # {"own": [addresses], "third": [addresses]}
    scripts: dict[str, list[str]] | None = None
    # SHA-256 of the app's own scripts read this time, by address.
    hashes: dict[str, str] = field(default_factory=dict)
    unread: list[dict[str, str]] = field(default_factory=list)

    def missed(self, part: str, why: str) -> None:
        self.unread.append({"part": part, "why": why[:MAX_WHY]})


def read_dns(host: str, reading: Reading) -> None:
    """A, AAAA, CNAME, MX and TXT of the host, and NS of its domain (a host has none of its own)."""
    asks = [(host, rtype) for rtype in HOST_TYPES] + [(_root_domain(host), "NS")]
    answers: dict[str, list[str]] = {}
    failed: list[str] = []
    for name, rtype in asks:
        answer = None if len(failed) >= MAX_FAILED_LOOKUPS else dns_lookup(name, rtype)
        if answer is None:
            failed.append(rtype)
        else:
            answers[rtype] = sorted(
                {v if rtype == "TXT" else v.rstrip(".").lower() for v in answer}
            )
    if failed:
        reading.missed("DNS", f"the lookup failed for {', '.join(failed)}")
    if all(t in answers for t in ADDRESS_TYPES) and not any(answers[t] for t in ADDRESS_TYPES):
        # A name with no address at all is an outage or a resolver's hiccup, not a new setup.
        reading.missed("DNS", "the name has no address right now")
        return
    reading.dns = answers


def read_certificate(url: str, reading: Reading) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        return
    try:
        info = fetch_certificate(parts.hostname or "", parts.port or 443)
    except TargetBlocked as exc:
        reading.missed("Certificate", str(exc))
        return
    if info.get("ok") is not True:
        # Not valid or no answer: the TLS check reports that. There is nothing to compare.
        reading.missed("Certificate", str(info.get("error") or "no answer"))
        return
    reading.certificate = {k: info[k] for k in ("fingerprint", "issuer", "names", "not_after")}


def security_headers(headers: httpx.Headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in SECURITY_HEADERS:
        if name in headers:
            value = " ".join(headers[name].split())
            out[name] = _NONCE.sub("'nonce-*'", value)[:MAX_HEADER]
    return out


def _hash(client: httpx.Client, url: str) -> str | None:
    """SHA-256 of one of the app's own scripts, or None when it couldn't be read whole."""
    digest = hashlib.sha256()
    size = 0
    try:
        with client.stream("GET", url, follow_redirects=False) as r:
            if r.status_code != 200 or detect_block(r.status_code, r.headers) is not None:
                return None
            if never_ends(r):
                return None
            deadline = time.monotonic() + MAX_SECONDS
            for chunk in r.iter_bytes():
                if time.monotonic() >= deadline:
                    return None  # not read whole in time: no hash rather than a wrong one
                size += len(chunk)
                if size > MAX_JS_BYTES:
                    return None
                digest.update(chunk)
    except (httpx.HTTPError, TargetBlocked):
        return None
    return digest.hexdigest()


def pick(urls: list[str], known: dict[str, Any], budget: int) -> list[str]:
    """Which own scripts to read this time. A file with a plain name can change without its
    address changing, so those go first; among equals the one read longest ago."""

    def order(url: str) -> tuple[bool, str]:
        return has_hashed_name(url), str((known.get(url) or {}).get("at", ""))

    return sorted(urls, key=order)[: max(budget, 0)]


def read_page(app: App, known: dict[str, Any], reading: Reading) -> None:
    """The home page's security headers and scripts. known: the own scripts of the last look."""
    home = f"{app.url}/"
    if not split_by_scope([home], app.scope_include, app.scope_exclude)[0]:
        return  # outside the scan scope: not looked at, like every other check
    with guarded_client(
        app.allowed_ports, timeout=TIMEOUT, scoped_header=header_for(app)
    ) as client:
        try:
            r, body = get_capped(client, home, MAX_HTML)
        except (httpx.HTTPError, TargetBlocked) as exc:
            reading.missed("Home page", type(exc).__name__)
            return
        block = detect_block(r.status_code, r.headers, body)
        if block is not None:
            reading.missed("Home page", f"the host's firewall answered ({block.evidence})")
            return
        if not r.is_success:
            reading.missed("Home page", f"it answered {r.status_code}")
            return
        reading.headers = security_headers(r.headers)
        if "html" not in r.headers.get("content-type", "").lower():
            reading.missed("Scripts", "the home page isn't HTML")
            return
        urls = script_urls(body.decode("utf-8", "replace"), str(r.url))
        hosts = {app.host, r.url.host.lower()}
        mine = [u for u in urls if host_of(u) in hosts]
        own = split_by_scope(mine, app.scope_include, app.scope_exclude)[0]
        reading.scripts = {"own": own, "third": [u for u in urls if u not in mine]}
        wanted = pick(own, known, REQUESTS - 1 - len(r.history))
        for url in wanted:
            found = _hash(client, url)
            if found is not None:
                reading.hashes[url] = found
        failed = len(wanted) - len(reading.hashes)
        if failed:
            reading.missed("Scripts", f"{failed} of the app's own scripts couldn't be read")


def read_app(app: App, known: dict[str, Any]) -> Reading:
    reading = Reading()
    host = (app.host or "").lower().rstrip(".")
    if has_domain(host) and ":" not in host:
        read_dns(host, reading)
    read_certificate(app.url or "", reading)
    read_page(app, known, reading)
    return reading
