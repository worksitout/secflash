"""Hetzner Cloud, with a read-only project token: which servers have a firewall, what each firewall
allows from anywhere, firewalls applied to nothing, and backups: servers with backups off, attached
volumes (no Hetzner backup covers them) and old snapshots. Also the reads for the exposure checks
(load balancers, networks, primary IPs). Reading firewalls here is what lets the Server page tell
a port that's really public from one Hetzner blocks. Only ever sends GET requests.

Uses: worker.jobs.cloud (base, backups, hetzner_exposure), worker.jobs.server.outside
(RISKY_PORTS). Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud import hetzner_exposure as exposure
from worker.jobs.cloud.backups import backups_off, old_snapshot
from worker.jobs.cloud.base import Skipped, allowed_ports, api_client, finding, get_json, unique
from worker.jobs.cloud.watch import Watch, lines, switch
from worker.jobs.server.outside import RISKY_PORTS

BASE = "https://api.hetzner.cloud/v1"
WORLD = {"0.0.0.0/0", "::/0"}
MAX_PAGES = 20


def _pages(client: httpx.Client, path: str, key: str, **params: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    page: int | None = 1
    for _ in range(MAX_PAGES):
        if page is None:
            break
        body = get_json(client, path, {**params, "page": page, "per_page": 50})
        out += body.get(key) or []
        page = ((body.get("meta") or {}).get("pagination") or {}).get("next_page")
    return out


def _span(rule: dict[str, Any]) -> tuple[int, int] | None:
    """The (first, last) port of a rule, or None when it has none (ICMP)."""
    port = str(rule.get("port") or "")
    first, _, last = port.partition("-")
    if not first.isdigit():
        return None
    return int(first), int(last) if last.isdigit() else int(first)


def _open_rules(firewall: dict[str, Any]) -> list[tuple[int, int]]:
    """Inbound TCP rules open to the whole internet."""
    spans: list[tuple[int, int]] = []
    for rule in firewall.get("rules") or []:
        if rule.get("direction") != "in" or rule.get("protocol") != "tcp":
            continue
        span = _span(rule)
        if span and WORLD & set(rule.get("source_ips") or []):
            spans.append(span)
    return spans


def _firewall_findings(firewall: dict[str, Any]) -> list[FindingIn]:
    name = str(firewall.get("name"))
    out: list[FindingIn] = []
    for first, last in _open_rules(firewall):
        for port, (service, _, why) in RISKY_PORTS.items():
            if first <= port <= last:
                out.append(
                    finding(
                        f"cloud.hetzner.open_port.{name}.{port}",
                        Severity.medium,
                        f"Firewall {name} lets anyone reach {service} (port {port})",
                        f"hetzner:{name}",
                        f"The rule is open to the whole internet: {why}.",
                        f"Limit port {port} to your own addresses in the Hetzner firewall.",
                        {"port": port},
                    )
                )
    return out


def _backup_findings(
    servers: list[dict[str, Any]], volumes: list[dict[str, Any]], snapshots: list[dict[str, Any]]
) -> list[FindingIn]:
    out: list[FindingIn] = []
    for server in servers:
        if server.get("backup_window"):
            continue
        name, place = str(server.get("name")), f"hetzner:{server.get('name')}"
        out.append(
            backups_off(
                check_id=f"cloud.hetzner.backups_off.{name}",
                kind="Server",
                name=name,
                place=place,
                where="in the Hetzner console, on the server's Backups tab",
            )
        )
        mine = [s for s in snapshots if (s.get("created_from") or {}).get("id") == server.get("id")]
        out += old_snapshot(
            check_id=f"cloud.hetzner.old_snapshot.{name}",
            kind="Server",
            name=name,
            place=place,
            stamps=[s.get("created") for s in mine],
        )
    for volume in volumes:
        if volume.get("server") is None:
            continue
        name = str(volume.get("name"))
        out.append(
            finding(
                f"cloud.hetzner.volume_no_backup.{name}",
                Severity.info,
                f"Volume {name} isn't in any Hetzner backup",
                f"hetzner:{name}",
                "Hetzner's backups and snapshots copy a server's own disk and skip attached "
                "volumes, so nothing copies this one for you.",
                "Copy its data somewhere else on a timer, such as with restic to a Storage Box.",
            )
        )
    return out


def _watched(servers: list[dict[str, Any]], firewalls: list[dict[str, Any]]) -> dict[str, Any]:
    """What to compare with the next check: each firewall's inbound rules, and each server's
    firewalls and backups."""
    watch = Watch()
    names = {f.get("id"): str(f.get("name")) for f in firewalls}
    for firewall in firewalls:
        rules = [
            f"{r.get('protocol')} {r.get('port') or 'any port'} from "
            + (", ".join(sorted(r.get("source_ips") or [])) or "nowhere")
            for r in firewall.get("rules") or []
            if r.get("direction") == "in"
        ]
        watch.note(
            f"firewall.{firewall.get('id')}",
            f"Firewall {firewall.get('name')}: what it lets in",
            lines(rules),
            notable=True,
        )
    for server in servers:
        key, name = f"server.{server.get('id')}", server.get("name")
        applied = (server.get("public_net") or {}).get("firewalls") or []
        watch.note(
            f"{key}.firewalls",
            f"Server {name}: firewalls applied",
            lines(names.get(f.get("id"), str(f.get("id"))) for f in applied),
            notable=True,
        )
        watch.note(f"{key}.backups", f"Server {name}: backups", switch(server.get("backup_window")))
    return watch.as_data()


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    with api_client(BASE, token) as client:
        servers = _pages(client, "/servers", "servers")
        firewalls = _pages(client, "/firewalls", "firewalls")
        volumes = _pages(client, "/volumes", "volumes")
        snapshots = _pages(client, "/images", "images", type="snapshot")
        balancers = skipped.try_read(
            "Load balancers",
            "",
            ["cloud.hetzner.lb_plain_http."],
            partial(_pages, client, "/load_balancers", "load_balancers"),
        )
        networks = skipped.try_read(
            "Networks",
            "",
            ["cloud.hetzner.no_delete_protection.network."],
            partial(_pages, client, "/networks", "networks"),
        )
        addresses = skipped.try_read(
            "Primary IPs",
            "",
            ["cloud.hetzner.unused_ip."],
            partial(_pages, client, "/primary_ips", "primary_ips"),
        )
    by_id = {f.get("id"): f for f in firewalls}
    used: set[Any] = set()
    findings: list[FindingIn] = []
    rows: list[dict[str, Any]] = []
    for server in servers:
        name = str(server.get("name"))
        net = server.get("public_net") or {}
        ids = [f.get("id") for f in net.get("firewalls") or []]
        used |= set(ids)
        applied = [by_id[i] for i in ids if i in by_id]
        ports, wide = allowed_ports(span for f in applied for span in _open_rules(f))
        rows.append(
            {
                "name": name,
                "ip": (net.get("ipv4") or {}).get("ip"),
                "firewalled": bool(ids),
                "backups": bool(server.get("backup_window")),
                "allowed_ports": ports,
                "allows_wide_range": wide,
            }
        )
        if not ids:
            findings.append(
                finding(
                    f"cloud.hetzner.no_firewall.{name}",
                    Severity.medium,
                    f"Server {name} has no Hetzner firewall",
                    f"hetzner:{name}",
                    "Every port it listens on can be reached from the internet, and Docker's "
                    "published ports go around ufw.",
                    "Create a firewall in the Hetzner console that allows only what you need, and "
                    "apply it to this server.",
                )
            )
    for firewall in firewalls:
        findings += _firewall_findings(firewall)
        if firewall.get("id") not in used:
            name = str(firewall.get("name"))
            findings.append(
                finding(
                    f"cloud.hetzner.unused_firewall.{name}",
                    Severity.info,
                    f"Firewall {name} isn't applied to any server",
                    f"hetzner:{name}",
                    "It protects nothing.",
                    "Apply it to a server or delete it.",
                )
            )
    findings += _backup_findings(servers, volumes, snapshots)
    findings += exposure.load_balancers(balancers)
    findings += exposure.delete_protection(servers, volumes, networks)
    findings += exposure.primary_ips(addresses)
    data = {
        "servers": rows,
        "firewalls": len(firewalls),
        "skipped": skipped.as_data(),
        "watch": _watched(servers, firewalls),
        # Hetzner knows addresses, not domains: these are servers to add, not apps.
        "found": found.listed(found.server(row["name"], row["ip"]) for row in rows),
    }
    return unique(findings), data
