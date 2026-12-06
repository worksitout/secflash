"""DigitalOcean: what's exposed beyond the firewalls. Turns what digitalocean.py read (named fields
only, never a database's connection details) into findings: a database with no trusted sources, a
load balancer that answers plain HTTP, a Kubernetes cluster without auto-upgrade or a control
plane firewall, a Space that lists its files to anyone, and a reserved IP or volume nothing uses.
The Space check is one plain GET of the bucket's own address, through the SSRF guard, pinned to
that host. A list that couldn't be read is None and says nothing.

Uses: core.targets, worker.jobs.cloud (base, exposure). Used by: worker.jobs.cloud.digitalocean.
"""

from typing import Any

import httpx

from core.findings import FindingIn, Severity
from core.targets import TargetBlocked, get_capped, guarded_client
from worker.jobs.cloud.base import CloudError, finding
from worker.jobs.cloud.exposure import plain_http, unused_ip

Items = list[dict[str, Any]] | None
SPACES_SUFFIX = ".digitaloceanspaces.com"
LISTING = b"<ListBucketResult"
LISTING_BYTES = 4096  # the listing's opening tag comes first
MAX_SPACES = 20


def databases(found: Items) -> list[FindingIn]:
    """`found` is each database's id, name and how many trusted sources it has (None: unread)."""
    out: list[FindingIn] = []
    for db in found or []:
        if db.get("trusted_sources") != 0:
            continue
        name = str(db.get("name"))
        out.append(
            finding(
                f"cloud.digitalocean.db_no_trusted_sources.{db.get('id')}",
                Severity.medium,
                f"Database {name} has no trusted sources",
                f"digitalocean:{name}",
                "No trusted source is set. DigitalOcean's docs say a database then accepts "
                "connections from any address, so only its password stands between it and "
                "the internet.",
                "In DigitalOcean, open the database's Settings, Trusted sources, and add only "
                "your own Droplets, apps or addresses.",
            )
        )
    return out


def load_balancers(balancers: Items) -> list[FindingIn]:
    out: list[FindingIn] = []
    for b in balancers or []:
        rules = b.get("forwarding_rules") or []
        if b.get("redirect_http_to_https") is not False:
            continue
        if not any(r.get("entry_protocol") == "http" for r in rules):
            continue
        name = str(b.get("name"))
        out.append(
            plain_http(
                check_id=f"cloud.digitalocean.lb_plain_http.{b.get('id') or name}",
                name=name,
                place=f"digitalocean:{name}",
                where="in DigitalOcean, under the load balancer's Settings, SSL",
            )
        )
    return out


def kubernetes(clusters: Items) -> list[FindingIn]:
    out: list[FindingIn] = []
    for cluster in clusters or []:
        cluster_id, name = cluster.get("id"), str(cluster.get("name"))
        place = f"digitalocean:{name}"
        if cluster.get("auto_upgrade") is False:
            out.append(
                finding(
                    f"cloud.digitalocean.k8s_no_auto_upgrade.{cluster_id}",
                    Severity.medium,
                    f"Kubernetes cluster {name} doesn't upgrade by itself",
                    place,
                    "Security fixes for Kubernetes arrive as patch releases. With automatic "
                    "upgrades off, the cluster keeps known holes until someone upgrades it.",
                    "In DigitalOcean, open the cluster's Settings and turn on automatic upgrades.",
                )
            )
        firewall = cluster.get("control_plane_firewall")
        if isinstance(firewall, dict) and firewall.get("enabled") is False:
            out.append(
                finding(
                    f"cloud.digitalocean.k8s_open_control_plane.{cluster_id}",
                    Severity.medium,
                    f"Kubernetes cluster {name}: anyone can reach the control plane",
                    place,
                    "The cluster's API answers every address on the internet, so a leaked "
                    "kubeconfig or a hole in the API server can be used from anywhere.",
                    "In DigitalOcean, open the cluster's Settings and turn on the control plane "
                    "firewall with only your own addresses.",
                )
            )
    return out


def lists_files(host: str) -> bool:
    """Whether a Space's own address lists its files to anyone."""
    try:
        with guarded_client(timeout=10, follow_redirects=False, only_hosts=[host]) as client:
            response, body = get_capped(client, f"https://{host}/", LISTING_BYTES)
    except (httpx.HTTPError, TargetBlocked) as exc:
        raise CloudError(f"Couldn't ask {host}: {type(exc).__name__}") from exc
    return response.status_code == 200 and LISTING in body


def space_hosts(endpoints: Items) -> list[str]:
    """The Spaces a CDN endpoint serves: the only Spaces this token can name."""
    hosts = {str(e.get("origin") or "").strip().lower() for e in endpoints or []}
    return sorted(h for h in hosts if h.endswith(SPACES_SUFFIX))[:MAX_SPACES]


def spaces(listed: dict[str, bool | None]) -> list[FindingIn]:
    """`listed` says per Space host whether it lists its files (None: it couldn't be asked)."""
    return [
        finding(
            f"cloud.digitalocean.space_lists_files.{host}",
            Severity.medium,
            f"Space {host.split('.')[0]} lists its files to anyone",
            f"digitalocean:{host}",
            "Its address answers with the name of every file in it, so a visitor can find and "
            "download files you never linked to, such as backups or exports.",
            "In DigitalOcean, open the Space's Settings and set File Listing to Restricted.",
        )
        for host, public in sorted(listed.items())
        if public
    ]


def reserved_ips(addresses: Items) -> list[FindingIn]:
    return [
        unused_ip(
            check_id=f"cloud.digitalocean.unused_ip.{a.get('ip')}",
            what="Reserved IP",
            ip=str(a.get("ip")),
            place=f"digitalocean:{a.get('ip')}",
        )
        for a in addresses or []
        if a.get("droplet") is None
    ]


def volumes(disks: Items) -> list[FindingIn]:
    return [
        finding(
            f"cloud.digitalocean.unused_volume.{v.get('id') or v.get('name')}",
            Severity.info,
            f"Volume {v.get('name')} isn't attached to a Droplet",
            f"digitalocean:{v.get('name')}",
            "It's still billed, and whatever is on it sits there with nobody looking after it.",
            "Attach it, or take a snapshot if you may need the data and delete it.",
        )
        for v in disks or []
        if not v.get("droplet_ids")
    ]
