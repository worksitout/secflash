"""The real server address behind a CDN, found without a Cloudflare token: the app's own name sits
on a CDN's or firewall service's addresses (worker.jobs.cdn_ranges), but another name of the same
domain points straight at one of your servers (a server added in SecFlash, or a machine a cloud
check read). Anyone who looks up that name can reach the server and go around the CDN. Built from
the DNS answers the attack surface check already has; sends nothing.
Uses: core.findings, worker.jobs.cdn_ranges. Used by: worker.jobs.attack_surface.
"""

from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.cdn_ranges import CDN_OR_WAF, behind_cdn, owner_of


def origin_findings(
    app_host: str, names: list[dict[str, Any]], yours: dict[str, str]
) -> list[FindingIn]:
    """One finding per name that shows a server's address while the app's own name is behind a
    CDN. `names` are the attack surface's rows (host, addresses); `yours` maps an address of
    one of your servers to its name."""
    rows = {str(r.get("host") or ""): r for r in names}
    app_row = rows.get(app_host.lower()) or {}
    front = behind_cdn([str(a) for a in app_row.get("addresses") or []])
    if front is None:
        return []
    out = []
    for host, row in sorted(rows.items()):
        if host == app_host.lower():
            continue
        shown = [str(a) for a in row.get("addresses") or [] if str(a) in yours]
        # An address of the CDN itself never counts, even when a server was added by that name.
        shown = [a for a in shown if (o := owner_of(a)) is None or o.kind not in CDN_OR_WAF]
        if not shown:
            continue
        address = shown[0]
        server = yours[address]
        out.append(
            FindingIn(
                check_id=f"surface.origin_exposed.{host}",
                category=Category.security,
                severity=Severity.medium,
                title=f"{host} shows the real address of the server behind {front.name}",
                location=host,
                summary=(
                    f"{app_host} sits behind {front.name}, but {host} points straight at "
                    f"{address}, the address of your server {server}. Anyone who looks up "
                    f"{host} can reach that server and go around {front.name}'s protection."
                ),
                evidence={
                    "app_host": app_host,
                    "in_front": front.name,
                    "host": host,
                    "address": address,
                    "server": server,
                },
                fix=(
                    f"Send {host} through {front.name} too, or give it another address. Then "
                    f"let the server accept web traffic only from {front.name}'s addresses."
                ),
            )
        )
    return out
