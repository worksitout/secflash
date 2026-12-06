"""Where each name of the attack surface points: one row per host with the end of its CNAME chain,
its addresses, the hosting platform it sits on (from the CNAME or Server header, else from the
address ranges of CDNs and firewall services) and whether the liveness probe got an
answer. Built from what the attack surface check already read (the DNS pass and the probe);
sends nothing.
Saved in the check's result as `names`, the one copy the Inventory table and the map read.
Uses: core.host_platform, worker.jobs.cdn_ranges, worker.jobs.dangling_dns.
Used by: worker.jobs.attack_surface.
"""

from typing import Any

from core.host_platform import platform_of
from worker.jobs.cdn_ranges import CDN_OR_WAF, owner_of
from worker.jobs.dangling_dns import DanglingResult

# What DNS said about a host. "unchecked": over the cap, out of time or a failed lookup.
RESOLVES = "resolves"
NO_ADDRESS = "no_address"
GONE = "gone"
DANGLING = "dangling"
UNCHECKED = "unchecked"


def build(
    hosts: list[str], dns: DanglingResult, live: list[dict[str, Any]], probed: bool
) -> list[dict[str, Any]]:
    """One row per host, in the order given. A row's `live` is None when no probe ran, so a host
    seen only in certificate logs is never called down."""
    answered = {str(r["host"]): r for r in live}
    rows: list[dict[str, Any]] = []
    for host in hosts:
        check = dns.hosts.get(host)
        probe = answered.get(host)
        cname = check.chain[-1] if check and len(check.chain) > 1 else ""
        if check is None:
            state = UNCHECKED
        elif check.state == "dangling":
            state = DANGLING
        elif not check.exists:
            state = GONE
        else:
            state = RESOLVES if check.addresses else NO_ADDRESS
        platform = platform_of(cname, str((probe or {}).get("webserver") or ""))
        addresses = list(check.addresses) if check else []
        name, firewall = (platform.name, platform.firewall) if platform else _by_address(addresses)
        rows.append(
            {
                "host": host,
                "dns": state,
                "cname": cname,
                "addresses": addresses,
                "platform": name,
                "platform_firewall": firewall,
                "live": (probe is not None) if probed else None,
                "url": (probe or {}).get("url"),
            }
        )
    return rows


def _by_address(addresses: list[str]) -> tuple[str, str]:
    """(platform, firewall) from the address ranges, when the CNAME and the Server header said
    nothing: the CDN or firewall service every address belongs to. A firewall service's own
    address means its firewall is in front. A cloud's address names nothing: it may well be one
    of your own servers there."""
    owners = [owner_of(a) for a in addresses]
    owner = owners[0] if owners else None
    if owner is None or owner.kind not in CDN_OR_WAF or any(o != owner for o in owners):
        return "", ""
    return owner.name, owner.name if owner.kind == "waf" else ""
