"""SSRF guard: the one gate for every outbound request to a scan target.

Blocks non-http(s) schemes, ports other than 80/443 (unless allowed per app), compose
service names, and any address that isn't public (private, loopback, link-local incl.
169.254.169.254, CGNAT, multicast, reserved, IPv6 equivalents incl. NAT64, IPv4-compatible
and site-local), and host names no DNS could hold. The check runs after DNS
resolution and again at connect time on every request and redirect, and the connection
is pinned to the checked address so DNS can't change between check and connect.
SECFLASH_DEV_ALLOW_LOCAL=1 (dev only) lets private and loopback addresses through on any
port; link-local (cloud metadata) stays blocked even then.
BLOCKED_NETWORKS lists public ranges that are refused too (the hosted version's own boxes).
An app's custom request header rides along only to the app's own origin (core.request_header).
Uses: httpx, httpcore, core.config, core.request_header. Used by: every worker check, Gatus config,
Playwright.
"""

import ipaddress
import socket
from collections.abc import Iterable
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

from core.bounded_read import read_capped
from core.config import get_settings
from core.request_header import ScopedHeader

DEFAULT_PORTS = {"http": 80, "https": 443}
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
MAX_LABEL = 63
# They count as global, but NAT64, IPv4-compatible and 6to4 addresses carry any IPv4 address
# inside (64:ff9b::7f00:1 and 2002:7f00:1:: are 127.0.0.1), and fec0::/10 is the old site-local
# range.
_BLOCKED_V6 = tuple(
    ipaddress.IPv6Network(net) for net in ("64:ff9b::/96", "::/96", "fec0::/10", "2002::/16")
)
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class TargetBlocked(ValueError):
    """The URL or address may not be scanned."""


class TargetUnresolvable(TargetBlocked):
    """The host name doesn't resolve (yet): blocked for scanning, but for uptime it's an
    outage to report, not a reason to stop watching."""


def _dev_local() -> bool:
    return get_settings().secflash_dev_allow_local


def _internal_names() -> set[str]:
    raw = get_settings().internal_hostnames
    return {n.strip().lower() for n in raw.split(",") if n.strip()} | {"localhost"}


@lru_cache(maxsize=8)
def _networks(raw: str) -> tuple[IPNetwork, ...]:
    """BLOCKED_NETWORKS as networks (core.config refuses to start with one it can't read)."""
    return tuple(ipaddress.ip_network(n.strip()) for n in raw.split(",") if n.strip())


def _in_blocked_network(ip: IPAddress) -> bool:
    return any(
        ip.version == net.version and ip in net
        for net in _networks(get_settings().blocked_networks)
    )


def _in_blocked_v6(ip: IPAddress) -> bool:
    if not isinstance(ip, ipaddress.IPv6Address) or ip.is_loopback:  # ::1 sits inside ::/96
        return False
    return any(ip in net for net in _BLOCKED_V6)


def check_ip(ip: IPAddress) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise TargetBlocked(f"address {ip} is not allowed")
    if _in_blocked_v6(ip) or _in_blocked_network(ip):
        raise TargetBlocked(f"address {ip} is not allowed")
    if ip.is_global:
        return
    if _dev_local() and (ip.is_private or ip.is_loopback):
        return
    raise TargetBlocked(f"address {ip} is not a public address")


def check_hostname(host: str) -> None:
    h = host.strip().rstrip(".").lower()
    if not h:
        raise TargetBlocked("missing host")
    try:
        check_ip(ipaddress.ip_address(h.strip("[]")))
        return
    except ValueError as exc:
        if isinstance(exc, TargetBlocked):
            raise
    if any(not label or len(label) > MAX_LABEL for label in h.split(".")):
        raise TargetBlocked(f"host {h[:80]} is not a valid name")
    internal = h in _internal_names() or h.endswith((".localhost", ".internal"))
    if internal and not (_dev_local() and h == "localhost"):
        raise TargetBlocked(f"host {h} is an internal name")
    if "." not in h and not _dev_local():
        raise TargetBlocked(f"host {h} is not a public domain name")


def check_url(url: str, allowed_ports: Iterable[int] = ()) -> str:
    """Check scheme, host name and port (no DNS). Returns the URL unchanged."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise TargetBlocked(f"scheme {scheme or '(none)'} is not allowed")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise TargetBlocked("bad port") from exc
    check_hostname(parts.hostname or "")
    if port not in (80, 443) and port not in set(allowed_ports) and not _dev_local():
        raise TargetBlocked(f"port {port} is not allowed for this app")
    return url


def resolve_checked(host: str, port: int) -> list[str]:
    """Resolve host and return its addresses; blocks if any address is not allowed."""
    check_hostname(host)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetUnresolvable(f"cannot resolve {host}") from exc
    except UnicodeError as exc:  # a name IDNA can't encode: a label too long once encoded
        raise TargetBlocked(f"host {host[:80]} is not a valid name") from exc
    addrs: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        check_ip(ipaddress.ip_address(addr))
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise TargetUnresolvable(f"no address for {host}")
    return addrs


def check_url_resolved(url: str, allowed_ports: Iterable[int] = ()) -> list[str]:
    """check_url plus DNS: for tools we can't pin (Playwright, Nuclei, Gatus)."""
    check_url(url, allowed_ports)
    parts = urlsplit(url)
    port = parts.port or DEFAULT_PORTS[parts.scheme.lower()]
    return resolve_checked(parts.hostname or "", port)


class _GuardedBackend(httpcore.SyncBackend):
    """Resolves and checks at connect time, then connects to the checked address."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        addrs = resolve_checked(host, port)
        last: Exception | None = None
        for addr in addrs:
            try:
                return super().connect_tcp(addr, port, timeout, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        assert last is not None
        raise last


class GuardedTransport(httpx.HTTPTransport):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        # TLS still verifies against the original host name (SNI and certificate);
        # only the TCP connect goes to the checked address.
        self._pool._network_backend = _GuardedBackend()


def guarded_client(
    allowed_ports: Iterable[int] = (),
    *,
    timeout: float = 15.0,
    follow_redirects: bool = True,
    max_redirects: int = 5,
    user_agent: str = "SecFlash/0.1 (+self-hosted app checker)",
    only_hosts: Iterable[str] | None = None,
    scoped_header: ScopedHeader | None = None,
) -> httpx.Client:
    """An httpx client that can only reach allowed targets. Never uses env proxies.

    only_hosts pins the client to an exact set of host names: every request (and redirect) to any
    other host is blocked, even a public one. It is how a check may reach a different host than the
    app's own, e.g. a Supabase or storage host the app's page names, without opening the client to
    the whole internet.

    scoped_header is the app's custom request header (core.request_header): added to every request
    to the app's own origin and taken off every other, redirect hops included."""
    ports = list(allowed_ports)
    hosts = {h.strip().rstrip(".").lower() for h in only_hosts} if only_hosts is not None else None

    def _on_request(request: httpx.Request) -> None:
        check_url(str(request.url), ports)
        if hosts is not None and (request.url.host or "").lower() not in hosts:
            raise TargetBlocked(f"host {request.url.host} is outside this check's hosts")
        if scoped_header is not None:
            scoped_header.apply(request)

    return httpx.Client(
        transport=GuardedTransport(),
        trust_env=False,
        timeout=timeout,
        follow_redirects=follow_redirects,
        max_redirects=max_redirects,
        headers={"User-Agent": user_agent},
        event_hooks={"request": [_on_request]},
    )


def get_capped(
    client: httpx.Client, url: str, max_bytes: int, **kwargs: Any
) -> tuple[httpx.Response, bytes]:
    """GET url and read at most max_bytes of the (decoded) body, so a huge file on a target can't
    run the worker out of memory, for at most about 25 seconds, so a stream that never ends can't
    stall it (core.bounded_read). The response is closed; use the returned bytes, not .content."""
    with client.stream("GET", url, **kwargs) as r:
        body = read_capped(r, max_bytes)
    return r, body


def normalize_app_url(raw: str) -> tuple[str, str, int | None]:
    """Turn user input into an app origin. Returns (origin, host, explicit_port)."""
    text = raw.strip()
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise TargetBlocked("only http and https apps")
    host = (parts.hostname or "").lower()
    if not host:
        raise TargetBlocked("missing host")
    try:
        port = parts.port
    except ValueError as exc:
        raise TargetBlocked("bad port") from exc
    if parts.username or parts.password:
        raise TargetBlocked("no user name or password in the address")
    netloc = host if ":" not in host else f"[{host}]"
    if port and port != DEFAULT_PORTS[scheme]:
        netloc = f"{netloc}:{port}"
    else:
        port = None
    return f"{scheme}://{netloc}", host, port
