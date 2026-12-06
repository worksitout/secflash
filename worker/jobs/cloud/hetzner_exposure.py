"""Hetzner Cloud: what's exposed or unguarded beyond the firewalls. Turns what hetzner.py read
(named fields only) into findings: a load balancer that answers plain HTTP, a server, volume or
network anyone with the console can delete in one click, and a primary IP assigned to nothing.
A list that couldn't be read is None and says nothing.

Uses: worker.jobs.cloud (base, exposure). Used by: worker.jobs.cloud.hetzner.
"""

from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding
from worker.jobs.cloud.exposure import plain_http, unused_ip

Items = list[dict[str, Any]] | None


def _answers_http(balancer: dict[str, Any]) -> bool:
    """A plain HTTP service. An HTTPS service with redirect_http on takes port 80 itself, so the
    two can't share it: a balancer set up that way has no HTTP service left."""
    return any(s.get("protocol") == "http" for s in balancer.get("services") or [])


def load_balancers(balancers: Items) -> list[FindingIn]:
    return [
        plain_http(
            check_id=f"cloud.hetzner.lb_plain_http.{b.get('name')}",
            name=str(b.get("name")),
            place=f"hetzner:{b.get('name')}",
            where="in the Hetzner console: make the service HTTPS and tick Redirect HTTP",
        )
        for b in balancers or []
        if _answers_http(b)
    ]


def _unprotected(kind: str, word: str, items: Items) -> list[FindingIn]:
    out: list[FindingIn] = []
    for item in items or []:
        if (item.get("protection") or {}).get("delete") is not False:
            continue
        name = str(item.get("name"))
        out.append(
            finding(
                f"cloud.hetzner.no_delete_protection.{kind}.{name}",
                Severity.info,
                f"{word} {name} has no delete protection",
                f"hetzner:{name}",
                "One wrong click, script or leaked token with write access can delete it, and "
                "Hetzner can't bring it back.",
                "Turn on protection for it in the Hetzner console, in its menu under Protection.",
            )
        )
    return out


def delete_protection(servers: Items, volumes: Items, networks: Items) -> list[FindingIn]:
    return (
        _unprotected("server", "Server", servers)
        + _unprotected("volume", "Volume", volumes)
        + _unprotected("network", "Network", networks)
    )


def primary_ips(addresses: Items) -> list[FindingIn]:
    return [
        unused_ip(
            check_id=f"cloud.hetzner.unused_ip.{a.get('name') or a.get('id')}",
            what="Primary IP",
            ip=str(a.get("ip")),
            place=f"hetzner:{a.get('name') or a.get('id')}",
        )
        for a in addresses or []
        if a.get("assignee_id") is None
    ]
