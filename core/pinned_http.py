"""An httpx client pinned to a set of hosts the admin saved (the OpenID Connect provider's issuer,
token and key endpoints), which may sit on this machine or the LAN. They are not scan targets, so
they don't go through the scan guard's public-only rule (core.targets). Instead the client follows
no redirects, ignores proxy env vars, checks the address again at connect time and connects to
the checked address, and still refuses cloud metadata / link-local, multicast and unspecified
addresses and SecFlash's own service names (Postgres, zap-control, host-audit and the rest).
Uses: httpx, httpcore, core.config, core.targets. Used by: app.services.oidc_provider.
"""

import ipaddress
import socket
from collections.abc import Iterable
from typing import Any

import httpcore
import httpx

from core.config import get_settings
from core.targets import IPAddress

# Compose service names of SecFlash itself, on top of the internal names in the settings.
OWN_SERVICES = {"host-audit", "secflash-host-audit", "work-init", "testsite"}


class EndpointBlocked(ValueError):
    """The address may not be reached."""


def own_service_names() -> set[str]:
    raw = get_settings().internal_hostnames
    names = {n.strip().lower() for n in raw.split(",") if n.strip()}
    return (names | OWN_SERVICES) - {"localhost"}


def check_ip(ip: IPAddress) -> None:
    """Private and loopback are fine (a provider on the LAN); metadata and broadcast-like are
    not."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise EndpointBlocked(f"address {ip} is not allowed")


def is_local(ip: IPAddress) -> bool:
    """A loopback or private (LAN) address: where plain http is allowed for a pinned client."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_private


def _resolve_checked(host: str, port: int, *, local_only: bool = False) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EndpointBlocked(f"cannot resolve {host}") from exc
    addrs: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        ip = ipaddress.ip_address(addr)
        check_ip(ip)
        if local_only and not is_local(ip):
            raise EndpointBlocked(f"{host} is not on this machine or the LAN: use https://")
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise EndpointBlocked(f"no address for {host}")
    return addrs


# (host, port) -> local_only: plain-http hosts may only resolve to loopback or LAN addresses.
Allowed = dict[tuple[str, int], bool]


class _PinnedBackend(httpcore.SyncBackend):
    """Connects only to the allowed hosts and ports, at an address checked at connect time."""

    def __init__(self, allowed: Allowed, what: str) -> None:
        self.allowed, self.what = allowed, what

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        name = host.strip("[]").lower()
        if (name, port) not in self.allowed:
            raise EndpointBlocked(f"{host}:{port} is not {self.what}")
        last: Exception | None = None
        for addr in _resolve_checked(name, port, local_only=self.allowed[(name, port)]):
            try:
                return super().connect_tcp(addr, port, timeout, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        assert last is not None
        raise last


def pinned_client(
    allowed: Allowed,
    *,
    what: str,
    timeout: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """An httpx client that reaches only the allowed (host, port) pairs: no redirects, no proxy
    env vars, the address checked again at connect time. `transport` replaces the network (tests
    use httpx.MockTransport); the host check on every request stays."""

    def _on_request(request: httpx.Request) -> None:
        req_host = (request.url.host or "").rstrip(".").lower()
        req_port = request.url.port or (443 if request.url.scheme == "https" else 80)
        if (req_host, req_port) not in allowed:
            raise EndpointBlocked(f"{req_host} is not {what}")

    if transport is None:
        real = httpx.HTTPTransport()
        real._pool._network_backend = _PinnedBackend(allowed, what)
        transport = real
    return httpx.Client(
        transport=transport,
        trust_env=False,
        timeout=timeout,
        follow_redirects=False,
        event_hooks={"request": [_on_request]},
    )
