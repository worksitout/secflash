"""Our own look at which ports an app's address answers on, for installs that may not ask Shodan's
InternetDB (the hosted version: core.cloud_mode). A plain TCP connect to a short list of ports on
the app's own host only, never on a subdomain (it may point at someone else's service). Nothing is
sent over a connection. It can't say which software or version answers, so no known holes.

IPv4 only: without an IPv6 route every port would read as closed. Every address goes through the
SSRF guard; if one is refused, none is looked at.
Uses: core.targets, worker.jobs.server.ports (scan). Used by: worker.jobs.attack_surface.
"""

from collections.abc import Iterable
from typing import Any

from core.targets import TargetBlocked, resolve_checked
from worker.jobs.server.ports import scan

MAX_ADDRESSES = 2
MAX_PORTS = 32


def look(host: str, ports: Iterable[int]) -> list[tuple[str, dict[str, Any]]]:
    """(address, {"ports": open ones, "vulns": []}) for the host's first IPv4 addresses, in the
    shape attack_surface reads InternetDB's answer in. Empty when the guard refuses the host or
    it has no IPv4 address."""
    wanted = sorted(set(ports))[:MAX_PORTS]
    try:
        addrs = resolve_checked(host, 443)
    except TargetBlocked:
        return []
    v4 = [a for a in addrs if ":" not in a][:MAX_ADDRESSES]
    return [(addr, {"ports": scan(addr, wanted), "vulns": []}) for addr in v4]
