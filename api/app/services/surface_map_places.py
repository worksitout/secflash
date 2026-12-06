"""The right-hand side of the attack surface map: what a server's box shows when it opens (its
containers and what each listens on, from the newest audit) and which ports answer at a place,
each with who saw it. A place nothing looked at has no port list (None), never an empty one.
Stored results only; nothing here sends a request.
Uses: app.models (Finding, Server, ServerAudit), app.services (expected_items, surface_names),
worker.jobs.attack_surface (RISKY_PORTS). Used by: app.services.surface_map.
"""

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models import Finding, Server, ServerAudit
from app.services import surface_names
from app.services.expected_items import server_scope
from app.services.expected_items import split as split_expected
from worker.jobs.attack_surface import RISKY_PORTS

PORT_NAMES = {
    **RISKY_PORTS,
    22: "SSH",
    25: "Mail",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    465: "Mail",
    587: "Mail",
    993: "Mail",
    8080: "HTTP",
    8443: "HTTPS",
}
TONES = {"critical": "critical", "medium": "warning", "info": "info"}
RANK = {"critical": 3, "warning": 2, "info": 1}
EXPOSURE = {
    "public": "open",
    "firewalled": "behind the firewall",
    "private": "private network",
    "local": "this box only",
    "unknown": "not tested from outside",
}
MAX_DETAILS = 30


@dataclass
class Port:
    port: int
    seen_by: str
    tone: str = "ok"
    finding_id: int | None = None

    @property
    def title(self) -> str:
        name = PORT_NAMES.get(self.port)
        return f"{self.port} {name}" if name else str(self.port)


def worst(tones: list[str]) -> str:
    """The most serious of some tones, or "" when none is a problem or a note."""
    ranked = [t for t in tones if t in RANK]
    return max(ranked, key=lambda t: RANK[t]) if ranked else ""


def server_details(
    db: Session, server: Server, audit: ServerAudit | None
) -> tuple[str, list[dict[str, Any]]]:
    """(the box's tone, its rows): one row per container with what it listens on, then what
    listens on the host itself. Empty rows when the audit only looked from outside."""
    if audit is None:
        return "muted", []
    shown, _ = split_expected(db, server_scope(server.id), audit.findings)
    exposed = {
        str(f.get("check_id", "")).rsplit(".", 1)[-1]: TONES.get(str(f.get("severity")), "")
        for f in shown
        if ".port_exposed." in str(f.get("check_id", ""))
    }
    tone = worst([TONES.get(str(f.get("severity")), "") for f in shown]) or "ok"
    by_owner: dict[str, list[dict[str, Any]]] = {}
    for row in audit.data.get("ports") or []:
        by_owner.setdefault(str(row.get("container") or ""), []).append(row)
    owners = [str(c.get("name")) for c in audit.data.get("containers") or [] if c.get("name")]
    details: list[dict[str, Any]] = []
    for owner in [*dict.fromkeys(owners), ""]:
        rows = by_owner.get(owner, [])
        if not owner and not rows:
            continue
        listens = ", ".join(
            f"{r['port']} {EXPOSURE.get(str(r.get('exposure')), '')}".strip() for r in rows
        )
        details.append(
            {
                "id": f"server:{server.id}:{owner or 'host'}",
                "title": owner or "On the host",
                "note": listens or "Publishes nothing",
                "tone": worst([exposed.get(str(r["port"]), "") for r in rows]),
                "finding_id": None,
            }
        )
    return tone, details[:MAX_DETAILS]


def _probe_port(url: str) -> int | None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return None
    return parts.port or (443 if parts.scheme == "https" else 80)


def ports_at(
    target: surface_names.Target,
    names: list[surface_names.Name],
    urls: dict[str, str],
    looks: dict[str, list[int]],
    looked_by: str,
    audit: ServerAudit | None,
    port_issues: dict[tuple[str, int], Finding],
) -> list[Port] | None:
    """The ports that answer at one place. None: nothing looked. A shared edge (a hosting
    platform, Cloudflare) only shows what answered for these names, not everything its addresses
    serve for other people."""
    found: dict[int, Port] = {}
    read = False
    for name in names:
        port = _probe_port(urls.get(name.host, "")) if name.live else None
        if port is not None:
            read = True
            found.setdefault(port, Port(port, "Answered the probe"))
    if target.kind not in (surface_names.HIDDEN, surface_names.HOSTING):
        for address in dict.fromkeys(a for n in names for a in n.addresses):
            if address not in looks:
                continue
            read = True
            for port in looks[address]:
                found.setdefault(port, Port(port, f"Seen by {looked_by}"))
                issue = port_issues.get((address, port))
                if issue is not None:
                    found[port].tone = TONES.get(issue.severity, "ok")
                    found[port].finding_id = issue.id
        if audit is not None and isinstance(audit.data.get("open_ports"), list):
            read = True
            for port in audit.data["open_ports"]:
                found.setdefault(int(port), Port(int(port), "Open from outside"))
    return [found[p] for p in sorted(found)] if read else None


def port_issues(findings: list[Finding]) -> dict[tuple[str, int], Finding]:
    """(address, port) -> the open "risky ports" issue that names it."""
    out: dict[tuple[str, int], Finding] = {}
    for f in findings:
        if not f.check_id.startswith("surface.ports."):
            continue
        evidence = f.evidence or {}
        for port in evidence.get("sensitive") or {}:
            if str(port).isdigit():
                out[(str(evidence.get("ip")), int(port))] = f
    return out
