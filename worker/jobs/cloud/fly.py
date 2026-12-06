"""Fly.io: the apps of the organization the token belongs to, their hostnames and public
addresses, and each app with a public port that answers plain HTTP without sending it on to
HTTPS. Works with a read-only organization token. Only ever GET, to the Machines API; a Machine's
config is read for its services alone, never its environment or files.

Uses: worker.jobs.cloud (base, found, watch). Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any
from urllib.parse import quote

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import CloudError, Skipped, api_client, finding, get_json
from worker.jobs.cloud.watch import Watch, switch

BASE = "https://api.machines.dev/v1/"
PERSONAL = "personal"
MAX_APPS = 100  # each one costs up to three calls
FLY_DEV = ".fly.dev"
NEEDS = "a token for the whole organization (fly tokens create readonly)"


def _orgs(client: httpx.Client) -> list[str]:
    """The organizations the token is for. A token that names none, or an older kind this call
    doesn't know, is tried as a personal one: a bad token is then refused by the apps list."""
    try:
        tokens = (get_json(client, "tokens/current") or {}).get("tokens") or []
    except CloudError:
        return [PERSONAL]
    slugs = sorted({str(t["org_slug"]) for t in tokens if t.get("org_slug")})
    return slugs or [PERSONAL]


def _ports(machines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    services = [s for m in machines for s in (m.get("config") or {}).get("services") or []]
    return [port for s in services for port in s.get("ports") or []]


def _web(port: dict[str, Any]) -> bool:
    return "http" in (port.get("handlers") or [])


def _plain(port: dict[str, Any]) -> bool:
    """A public port that speaks HTTP without TLS and doesn't redirect to HTTPS."""
    return _web(port) and "tls" not in port["handlers"] and port.get("force_https") is not True


def _plain_http(name: str, ports: list[dict[str, Any]]) -> list[FindingIn]:
    numbers = sorted({int(p["port"]) for p in ports if _plain(p) and p.get("port")})
    if not numbers:
        return []
    listed = ", ".join(str(n) for n in numbers)
    return [
        finding(
            f"cloud.fly.http_not_forced.{name}",
            Severity.info,
            f"{name} answers plain HTTP without redirecting to HTTPS",
            f"fly:{name}",
            f"Port {listed} serves the app over plain HTTP, so visitors arriving that way stay "
            "on it.",
            "Set force_https = true in the app's fly.toml (under [http_service], or on the "
            "port of its [[services]]) and deploy.",
            {"ports": numbers},
        )
    ]


def _app(
    client: httpx.Client, skipped: Skipped, watch: Watch, app: dict[str, Any]
) -> tuple[list[FindingIn], dict[str, Any], list[found.Entry | None]]:
    """One app's findings, what to show of it, and its addresses that could be apps."""
    name = str(app.get("name"))
    path = f"apps/{quote(name, safe='')}"
    # One app's pages can be gone (deleted since the list was read) or refused: that app's
    # part is listed as not read, its finding stays as it was, and the other apps are read.
    machines = (
        skipped.read_item(
            "Machines",
            NEEDS,
            (f"cloud.fly.http_not_forced.{name}",),
            partial(get_json, client, f"{path}/machines"),
        )
        if app.get("machine_count")
        else []
    )
    ports = _ports([m for m in machines or [] if isinstance(m, dict)])
    if any(_web(p) for p in ports):
        forced = not any(_plain(p) for p in ports)
        key = f"app.{app.get('id')}.force_https"
        watch.note(key, f"{name}: force HTTPS", switch(forced), notable=True)
    certificates = skipped.read_item(
        "Hostnames", NEEDS, (), partial(get_json, client, f"{path}/certificates")
    )
    hosts = [c.get("hostname") for c in (certificates or {}).get("certificates") or []]
    assigned = skipped.read_item(
        "Addresses", NEEDS, (), partial(get_json, client, f"{path}/ip_assignments")
    )
    ips = [ip for ip in (assigned or {}).get("ips") or [] if not ip.get("egress")]
    public = any(_web(p) for p in ports)
    addresses = hosts or ([f"{name}{FLY_DEV}"] if public else [])
    shown = {
        "name": name,
        "hostnames": [str(h) for h in hosts if h],
        "dedicated_ips": sorted(str(ip.get("ip")) for ip in ips if not ip.get("shared")),
        "shared_ips": sorted(str(ip.get("ip")) for ip in ips if ip.get("shared")),
    }
    return _plain_http(name, ports), shown, [found.app(name, a) for a in addresses]


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    watch = Watch()
    findings: list[FindingIn] = []
    shown: list[dict[str, Any]] = []
    entries: list[found.Entry | None] = []
    with api_client(BASE, token) as client:
        apps: list[dict[str, Any]] = []
        for org in _orgs(client):
            apps += (get_json(client, "apps", {"org_slug": org}) or {}).get("apps") or []
        for app in apps[:MAX_APPS]:
            new, seen, addresses = _app(client, skipped, watch, app)
            findings += new
            shown.append(seen)
            entries += addresses
    data = {
        "apps": shown,
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": found.listed(entries),
    }
    return findings, data
