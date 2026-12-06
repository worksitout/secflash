"""Names a sending address for the DMARC reports: its reverse DNS name, kept only when that name
resolves back to the same address (anyone can set the reverse name of their own address to
mail.google.com, so an unconfirmed name would hide an unknown sender behind a known service), and
its country from the offline country database. Only DNS is asked; the address itself never is.
At most MAX_LOOKUPS new addresses per run; the rest stay unnamed.
Uses: dnspython, worker.jobs.geo. Used by: worker.jobs.dmarc.run.
"""

import ipaddress
from collections.abc import Callable

import dns.exception
import dns.resolver
import dns.reversename

from worker.jobs.geo import country

MAX_LOOKUPS = 100
LIFETIME = 3.0

Lookup = Callable[[str, str], list[str]]


def dns_lookup(name: str, rtype: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = LIFETIME
    try:
        answer = resolver.resolve(name, rtype)
    except (dns.exception.DNSException, ValueError):
        return []
    return [r.to_text().rstrip(".") for r in answer]


def confirmed_name(ip: str, lookup: Lookup = dns_lookup) -> str:
    """The forward-confirmed reverse name of ip, or ""."""
    try:
        addr = ipaddress.ip_address(ip)
        reverse = dns.reversename.from_address(ip).to_text()
    except (ValueError, dns.exception.DNSException):
        return ""
    for name in lookup(reverse, "PTR")[:3]:
        name = name.lower()
        if not name or len(name) > 255:
            continue
        forward = lookup(name, "A" if addr.version == 4 else "AAAA")
        if any(_same(addr, f) for f in forward):
            return name
    return ""


def _same(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, text: str) -> bool:
    try:
        return ipaddress.ip_address(text) == addr
    except ValueError:
        return False


class Namer:
    """Names addresses for one run, each address once."""

    def __init__(self, lookup: Lookup = dns_lookup, max_lookups: int = MAX_LOOKUPS) -> None:
        self.lookup = lookup
        self.left = max_lookups
        self.known: dict[str, tuple[str, str]] = {}

    def name(self, ip: str) -> tuple[str, str]:
        """(confirmed host name or "", country code or "")."""
        if ip in self.known:
            return self.known[ip]
        host = ""
        if self.left > 0:
            self.left -= 1
            host = confirmed_name(ip, self.lookup)
        found = (host, (country(ip) or "")[:2])
        self.known[ip] = found
        return found
