"""DigitalOcean, with a read-only token: which Droplets have a Cloud Firewall, what each firewall
allows from anywhere, firewalls applied to nothing, and backups: Droplets with backups off and old
snapshots. A firewall reaches a Droplet by its ID or by a tag, so both count. What each
Droplet's firewalls let in is kept too, for the Server page's ports table. Also the reads for the
exposure checks (databases, load balancers, Kubernetes, CDN endpoints, reserved IPs, volumes): of
a database only its id, name and number of trusted sources are kept. A token without the scope
for a part says so for that part and the rest runs. Only ever sends GET requests to the API.

Uses: worker.jobs.cloud (base, backups, digitalocean_exposure), worker.jobs.server.outside
(RISKY_PORTS). Used by: worker.jobs.cloud.
"""

from collections.abc import Iterator
from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import digitalocean_exposure as exposure
from worker.jobs.cloud import found
from worker.jobs.cloud.backups import backups_off, old_snapshot
from worker.jobs.cloud.base import (
    Skipped,
    allowed_ports,
    api_client,
    finding,
    get_json,
    unique,
)
from worker.jobs.cloud.watch import Watch, lines
from worker.jobs.server.outside import RISKY_PORTS

BASE = "https://api.digitalocean.com/v2"
WORLD = {"0.0.0.0/0", "::/0"}
EVERY_PORT = (1, 65535)
MAX_PAGES = 20


def _bodies(client: httpx.Client, path: str, **params: str) -> Iterator[dict[str, Any]]:
    for page in range(1, MAX_PAGES + 1):
        body = get_json(client, path, {**params, "page": page, "per_page": 200})
        yield body
        if not ((body.get("links") or {}).get("pages") or {}).get("next"):
            break


def _pages(client: httpx.Client, path: str, key: str, **params: str) -> list[dict[str, Any]]:
    return [item for body in _bodies(client, path, **params) for item in body.get(key) or []]


def _backup_policies(client: httpx.Client) -> dict[str, Any]:
    """Each Droplet's backup policy, by Droplet id as text: this list is an object, not an array."""
    out: dict[str, Any] = {}
    for body in _bodies(client, "/droplets/backups/policies"):
        out.update(body.get("policies") or {})
    return out


def _databases(client: httpx.Client) -> list[dict[str, Any]]:
    """Each database with how many trusted sources it has. Nothing else of it is kept: the list
    carries connection details."""
    out: list[dict[str, Any]] = []
    for db in _pages(client, "/databases", "databases"):
        rules = get_json(client, f"/databases/{db.get('id')}/firewall").get("rules") or []
        out.append({"id": db.get("id"), "name": db.get("name"), "trusted_sources": len(rules)})
    return out


def _exposure(client: httpx.Client, skipped: Skipped) -> list[FindingIn]:
    """The exposure checks: each part reads with its own scope, and says so without it."""

    def part(check: str, scope: str, ids: list[str], path: str, key: str) -> exposure.Items:
        return skipped.try_read(check, scope, ids, partial(_pages, client, path, key))

    stores = skipped.try_read(
        "Database trusted sources",
        "database:read",
        ["cloud.digitalocean.db_no_trusted_sources."],
        partial(_databases, client),
    )
    balancers = part(
        "Load balancers",
        "load_balancer:read",
        ["cloud.digitalocean.lb_plain_http."],
        "/load_balancers",
        "load_balancers",
    )
    clusters = part(
        "Kubernetes clusters",
        "kubernetes:read",
        ["cloud.digitalocean.k8s_no_auto_upgrade.", "cloud.digitalocean.k8s_open_control_plane."],
        "/kubernetes/clusters",
        "kubernetes_clusters",
    )
    endpoints = part(
        "Spaces file listing",
        "cdn:read",
        ["cloud.digitalocean.space_lists_files."],
        "/cdn/endpoints",
        "endpoints",
    )
    addresses = part(
        "Reserved IPs",
        "reserved_ip:read",
        ["cloud.digitalocean.unused_ip."],
        "/reserved_ips",
        "reserved_ips",
    )
    disks = part(
        "Volumes",
        "block_storage:read",
        ["cloud.digitalocean.unused_volume."],
        "/volumes",
        "volumes",
    )
    listed = {
        host: skipped.try_read(
            "Spaces file listing",
            "",
            [f"cloud.digitalocean.space_lists_files.{host}"],
            partial(exposure.lists_files, host),
        )
        for host in exposure.space_hosts(endpoints)
    }
    return (
        exposure.databases(stores)
        + exposure.load_balancers(balancers)
        + exposure.kubernetes(clusters)
        + exposure.spaces(listed)
        + exposure.reserved_ips(addresses)
        + exposure.volumes(disks)
    )


def _span(ports: str) -> tuple[int, int] | None:
    """The (first, last) port of a rule. "0" or "all" means every port."""
    if ports in ("0", "all"):
        return EVERY_PORT
    first, _, last = ports.partition("-")
    if not first.isdigit():
        return None
    return int(first), int(last) if last.isdigit() else int(first)


def _open_rules(firewall: dict[str, Any]) -> list[tuple[int, int]]:
    """Inbound TCP rules open to the whole internet."""
    spans: list[tuple[int, int]] = []
    for rule in firewall.get("inbound_rules") or []:
        addresses = (rule.get("sources") or {}).get("addresses") or []
        span = _span(str(rule.get("ports") or ""))
        if rule.get("protocol") == "tcp" and span and WORLD & set(addresses):
            spans.append(span)
    return spans


def _firewall_findings(firewall: dict[str, Any]) -> list[FindingIn]:
    name = str(firewall.get("name"))
    place = f"digitalocean:{name}"
    out: list[FindingIn] = []
    for first, last in _open_rules(firewall):
        if (first, last) == EVERY_PORT:
            out.append(
                finding(
                    f"cloud.digitalocean.all_ports.{name}",
                    Severity.medium,
                    f"Firewall {name} lets anyone reach every port",
                    place,
                    "A rule is open to the whole internet on all TCP ports, so it blocks nothing.",
                    "Replace it with rules for only the ports you need.",
                )
            )
            continue
        for port, (service, _, why) in RISKY_PORTS.items():
            if first <= port <= last:
                out.append(
                    finding(
                        f"cloud.digitalocean.open_port.{name}.{port}",
                        Severity.medium,
                        f"Firewall {name} lets anyone reach {service} (port {port})",
                        place,
                        f"The rule is open to the whole internet: {why}.",
                        f"Limit port {port} to your own addresses in the DigitalOcean firewall.",
                        {"port": port},
                    )
                )
    return out


def _covers(firewall: dict[str, Any], droplet: dict[str, Any]) -> bool:
    by_id = droplet.get("id") in (firewall.get("droplet_ids") or [])
    return by_id or bool(set(firewall.get("tags") or []) & set(droplet.get("tags") or []))


def _public_ip(droplet: dict[str, Any]) -> str | None:
    for net in (droplet.get("networks") or {}).get("v4") or []:
        if net.get("type") == "public":
            return net.get("ip_address")
    return None


def _backup_findings(
    droplet: dict[str, Any], enabled: bool | None, snapshots: list[dict[str, Any]] | None
) -> list[FindingIn]:
    """`enabled` is None when the policy couldn't be read, and `snapshots` likewise."""
    if enabled is not False:
        return []
    droplet_id, name = droplet.get("id"), str(droplet.get("name"))
    place = f"digitalocean:{name}"
    out = [
        backups_off(
            check_id=f"cloud.digitalocean.backups_off.{droplet_id}",
            kind="Droplet",
            name=name,
            place=place,
            where="in DigitalOcean, on the Droplet's Backups tab",
        )
    ]
    mine = [s for s in snapshots or [] if str(s.get("resource_id")) == str(droplet_id)]
    out += old_snapshot(
        check_id=f"cloud.digitalocean.old_snapshot.{droplet_id}",
        kind="Droplet",
        name=name,
        place=place,
        stamps=[s.get("created_at") for s in mine],
    )
    return out


OWN_SOURCES = ("droplet_ids", "load_balancer_uids", "kubernetes_ids")


def _rule_text(rule: dict[str, Any]) -> str:
    sources = rule.get("sources") or {}
    who = [*(sources.get("addresses") or []), *(f"tag {t}" for t in sources.get("tags") or [])]
    own = sum(len(sources.get(key) or []) for key in OWN_SOURCES)
    if own:
        who.append(f"{own} of your own machines")
    ports = rule.get("ports") or "any port"
    return f"{rule.get('protocol')} {ports} from {', '.join(sorted(who)) or 'nowhere'}"


def _watched(droplets: list[dict[str, Any]], firewalls: list[dict[str, Any]]) -> dict[str, Any]:
    """What to compare with the next check: each firewall's inbound rules and each Droplet's
    firewalls."""
    watch = Watch()
    for firewall in firewalls:
        watch.note(
            f"firewall.{firewall.get('id')}",
            f"Firewall {firewall.get('name')}: what it lets in",
            lines(_rule_text(r) for r in firewall.get("inbound_rules") or []),
            notable=True,
        )
    for droplet in droplets:
        watch.note(
            f"droplet.{droplet.get('id')}.firewalls",
            f"Droplet {droplet.get('name')}: firewalls applied",
            lines(str(f.get("name")) for f in firewalls if _covers(f, droplet)),
            notable=True,
        )
    return watch.as_data()


def _found(rows: list[dict[str, Any]], apps: list[dict[str, Any]] | None) -> list[found.Entry]:
    """What could be added to SecFlash: App Platform apps by their own domains (or the address
    DigitalOcean gave them), and Droplets as servers."""
    entries = [found.server(row["name"], row["ip"]) for row in rows]
    for app in apps or []:
        spec = app.get("spec") or {}
        domains = [d.get("domain") for d in spec.get("domains") or []]
        entries += [found.app(spec.get("name"), a) for a in domains or [app.get("live_url")]]
    return found.listed(entries)


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    with api_client(BASE, token) as client:
        droplets = _pages(client, "/droplets", "droplets")
        firewalls = _pages(client, "/firewalls", "firewalls")
        apps = skipped.try_read(
            "App Platform apps", "app:read", [], partial(_pages, client, "/apps", "apps")
        )
        policies = skipped.read(
            "Droplet backups",
            "droplet:read",
            ["cloud.digitalocean.backups_off."],
            partial(_backup_policies, client),
        )
        snapshots = skipped.read(
            "Snapshot age",
            "snapshot:read",
            ["cloud.digitalocean.old_snapshot."],
            partial(_pages, client, "/snapshots", "snapshots", resource_type="droplet"),
        )
        findings = _exposure(client, skipped)
    rows: list[dict[str, Any]] = []
    for droplet in droplets:
        name = str(droplet.get("name"))
        applied = [f for f in firewalls if _covers(f, droplet)]
        ports, wide = allowed_ports(span for f in applied for span in _open_rules(f))
        policy = (policies or {}).get(str(droplet.get("id"))) or {}
        backups = policy.get("backup_enabled")
        findings += _backup_findings(droplet, backups, snapshots)
        rows.append(
            {
                "name": name,
                "ip": _public_ip(droplet),
                "firewalled": bool(applied),
                "backups": backups,
                "allowed_ports": ports,
                "allows_wide_range": wide,
            }
        )
        if not applied:
            findings.append(
                finding(
                    # By id: DigitalOcean lets two Droplets share a name.
                    f"cloud.digitalocean.no_firewall.{droplet.get('id') or name}",
                    Severity.medium,
                    f"Droplet {name} has no Cloud Firewall",
                    f"digitalocean:{name}",
                    "Every port it listens on can be reached from the internet, and Docker's "
                    "published ports go around ufw.",
                    "Create a Cloud Firewall in DigitalOcean that allows only what you need, and "
                    "apply it to this Droplet.",
                )
            )
    for firewall in firewalls:
        findings += _firewall_findings(firewall)
        if not any(_covers(firewall, d) for d in droplets):
            name = str(firewall.get("name"))
            findings.append(
                finding(
                    f"cloud.digitalocean.unused_firewall.{name}",
                    Severity.info,
                    f"Firewall {name} isn't applied to any Droplet",
                    f"digitalocean:{name}",
                    "It protects nothing.",
                    "Apply it to a Droplet or delete it.",
                )
            )
    data = {
        "droplets": rows,
        "firewalls": len(firewalls),
        "skipped": skipped.as_data(),
        "watch": _watched(droplets, firewalls),
        "found": _found(rows, apps),
    }
    return unique(findings), data
