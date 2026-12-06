"""Where each name of an app's attack surface points and what stands in front of it, read from
stored results only: the attack surface check's `names` (DNS and the probe), Cloudflare's hosting
check (proxied or not), Hetzner's and DigitalOcean's (the machine at an address and its firewall)
and the servers added to SecFlash. The Inventory's Domains table and the attack surface map both
read this, so they can't disagree. Nothing here sends a request. What no check read is "unknown",
never "fine".
Uses: app.models (CloudCheck, Server, ServerAudit), core.cloud_mode.
Used by: app.services (inventory_lists, surface_map).
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CloudCheck, Server, ServerAudit
from core import cloud_mode

# What stands in front of a name.
PROXY = "proxy"  # Cloudflare's proxy, from the hosting check
FIREWALL = "firewall"  # a Hetzner or DigitalOcean firewall on the machine
PLATFORM = "platform"  # a hosting platform that always runs a firewall
NO_FIREWALL = "none"  # the host says the machine has no firewall
AROUND_PROXY = "around"  # a Cloudflare record that isn't proxied, and nothing else known
UNKNOWN = "unknown"  # no check read it

# Where a name ends up.
SERVER = "server"  # a server added to SecFlash
MACHINE = "machine"  # a Hetzner server or DigitalOcean droplet from the hosting check
HOSTING = "hosting"  # a hosting platform
HIDDEN = "hidden"  # behind Cloudflare's proxy: the origin isn't visible from outside
ADDRESS = "address"  # an address nothing else is known about
MISSING = "missing"  # the CNAME's target doesn't exist
NOWHERE = "nowhere"  # no address, or DNS wasn't read

MACHINES = (("hetzner", "servers", "Hetzner"), ("digitalocean", "droplets", "DigitalOcean"))


@dataclass(frozen=True)
class Front:
    kind: str
    label: str = ""
    detail: str = ""


@dataclass(frozen=True)
class Target:
    kind: str
    # The same for every name that ends up in the same place.
    key: str = ""
    label: str = ""
    detail: str = ""
    server_id: int | None = None


@dataclass(frozen=True)
class Name:
    host: str
    dns: str  # resolves, no_address, gone, dangling or unchecked (worker.jobs.surface_names)
    cname: str
    addresses: tuple[str, ...]
    live: bool | None  # None: no probe ran
    front: Front
    target: Target


@dataclass
class Sources:
    """The hosting checks and servers a name is matched against, each with when it was read."""

    proxied: dict[str, bool] = field(default_factory=dict)
    machines: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)
    servers: dict[str, Server] = field(default_factory=dict)
    audits: dict[int, ServerAudit] = field(default_factory=dict)
    read_at: dict[str, datetime | None] = field(default_factory=dict)


def _latest_audits(db: Session) -> dict[int, ServerAudit]:
    """The newest finished audit of each server."""
    out: dict[int, ServerAudit] = {}
    rows = db.scalars(
        select(ServerAudit).where(ServerAudit.status == "done").order_by(ServerAudit.id.desc())
    )
    for row in rows:
        out.setdefault(row.server_id, row)
    return out


def sources(db: Session) -> Sources:
    out = Sources()
    cloudflare = db.get(CloudCheck, "cloudflare")
    if cloudflare is not None and cloudflare.checked_at is not None:
        zones = [z for z in cloudflare.data.get("zones") or [] if isinstance(z.get("names"), dict)]
        for zone in zones:
            out.proxied.update({str(k): bool(v) for k, v in zone["names"].items()})
        if zones:
            out.read_at["cloudflare"] = cloudflare.checked_at
    for provider, key, vendor in MACHINES:
        row = db.get(CloudCheck, provider)
        if row is None or row.checked_at is None:
            continue
        out.read_at[provider] = row.checked_at
        for machine in row.data.get(key) or []:
            if machine.get("ip"):
                out.machines[str(machine["ip"])] = (vendor, machine)
    out.audits = _latest_audits(db)
    for server in db.scalars(select(Server)):
        if server.is_local and not cloud_mode.host_checks_allowed():
            continue  # hosted: the box SecFlash runs on isn't the customer's
        out.servers[server.host.lower()] = server
        audit = out.audits.get(server.id)
        if audit is not None and audit.data.get("address"):
            out.servers[str(audit.data["address"])] = server
    return out


def _ports_text(ports: list[Any]) -> str:
    shown = ", ".join(str(p) for p in ports[:6])
    return f"Lets in {shown}{' and more' if len(ports) > 6 else ''}" if ports else "Lets nothing in"


def _machine_front(vendor: str, machine: dict[str, Any]) -> Front:
    if not machine.get("firewalled"):
        return Front(NO_FIREWALL, "No firewall", f"{vendor}: none set")
    if machine.get("allows_wide_range") or "allowed_ports" not in machine:
        return Front(FIREWALL, f"{vendor} firewall", "Lets a wide range in")
    return Front(FIREWALL, f"{vendor} firewall", _ports_text(list(machine["allowed_ports"])))


def _server_of(addresses: tuple[str, ...], src: Sources) -> Server | None:
    return next((src.servers[a] for a in addresses if a in src.servers), None)


def _front(
    row: dict[str, Any],
    src: Sources,
    machine: tuple[str, dict[str, Any]] | None,
    server: Server | None,
) -> Front:
    proxied = src.proxied.get(str(row["host"]))
    if proxied:
        return Front(PROXY, "Cloudflare", "Proxied")
    if machine is not None:
        return _machine_front(*machine)
    # The audit matched this box to its host's firewall by machine name (audit.cloud_firewall).
    audit = src.audits.get(server.id) if server is not None else None
    if audit is not None and audit.data.get("firewall"):
        return Front(FIREWALL, f"{audit.data['firewall']} firewall")
    if row.get("platform_firewall"):
        return Front(PLATFORM, str(row["platform_firewall"]), "Always on")
    if proxied is False:
        return Front(AROUND_PROXY, "No proxy", "Cloudflare: DNS only")
    return Front(UNKNOWN)


def _target(
    row: dict[str, Any],
    front: Front,
    machine: tuple[str, dict[str, Any]] | None,
    server: Server | None,
) -> Target:
    addresses = [str(a) for a in row.get("addresses") or []]
    if row.get("dns") == "dangling":
        cname = str(row.get("cname") or "")
        return Target(MISSING, f"missing:{cname}", cname, "Doesn't exist")
    if front.kind == PROXY or row.get("platform") == "Cloudflare":
        return Target(HIDDEN, "hidden:cloudflare", "Behind Cloudflare", "Origin not visible")
    if row.get("platform"):
        platform = str(row["platform"])
        return Target(HOSTING, f"hosting:{platform}", platform, "Hosting platform")
    if server is not None:
        return Target(SERVER, f"server:{server.id}", server.name, addresses[0], server.id)
    if machine is not None:
        vendor, found = machine
        kind = "droplet" if vendor == "DigitalOcean" else "server"
        return Target(
            MACHINE, f"machine:{found['ip']}", str(found.get("name") or ""), f"{vendor} {kind}"
        )
    if addresses:
        return Target(ADDRESS, f"address:{addresses[0]}", addresses[0], "")
    return Target(NOWHERE)


def read(names: list[dict[str, Any]], src: Sources) -> list[Name]:
    """The stored rows of one attack surface result, each with its front and target."""
    out: list[Name] = []
    for row in names:
        if not isinstance(row, dict) or not row.get("host"):
            continue
        addresses = tuple(str(a) for a in row.get("addresses") or [])
        machine = next((src.machines[a] for a in addresses if a in src.machines), None)
        server = _server_of(addresses, src)
        front = _front(row, src, machine, server)
        out.append(
            Name(
                host=str(row["host"]),
                dns=str(row.get("dns") or "unchecked"),
                cname=str(row.get("cname") or ""),
                addresses=addresses,
                live=row.get("live"),
                front=front,
                target=_target(row, front, machine, server),
            )
        )
    return out


def stored(data: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The `names` of an attack surface result. None: saved before names were kept."""
    names = data.get("names")
    return names if isinstance(names, list) else None
