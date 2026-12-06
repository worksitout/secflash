"""The attack surface map of one app: boxes in five fixed columns (domain, names, firewall or
proxy, server or host, what answers) and the lines between them, built from stored results: the
attack surface check (names, DNS, the probe, ports), the hosting checks, server audits and the
app's open issues by host. Names that don't answer fold into one box; past a size, fine names on
the same place fold too. Each part says when it was read; what no check read is "not checked".
Nothing here sends a request.
Uses: app.models, app.services (check_results, surface_names, surface_map_places), core.cloud_mode.
Used by: app.routes.inventory, app.mcptools.inventory.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding
from app.services import surface_map_places as places
from app.services import surface_names as sn
from app.services.check_results import latest_result
from core import cloud_mode

SOURCE = "attack_surface"
# Past this many fine, answering names, each place keeps a few and folds the rest.
MAX_FINE_NAMES = 24
KEEP_PER_PLACE = 4
MAX_PORTS = 8
PROBLEM = ("critical", "warning")
SLOTS = {sn.NO_FIREWALL, sn.AROUND_PROXY, sn.UNKNOWN}
# The inventory finding itself (a list of every name) is not a problem of one host.
NOT_ISSUES = ("surface.subdomains",)


@dataclass
class Graph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: dict[str, dict[str, Any]] = field(default_factory=dict)

    def node(self, node_id: str, column: str, kind: str, title: str, **more: Any) -> str:
        self.nodes.setdefault(
            node_id,
            {
                "id": node_id,
                "column": column,
                "kind": kind,
                "title": title,
                "subtitle": "",
                "note": "",
                "tone": "",
                "mono": False,
                "slot": False,
                "finding_id": None,
                "link": "",
                "details": [],
                **more,
            },
        )
        return node_id

    def edge(self, a: str, b: str, tone: str = "neutral", style: str = "solid") -> None:
        self.edges.setdefault(
            f"{a}>{b}", {"id": f"{a}>{b}", "source": a, "target": b, "tone": tone, "style": style}
        )


def _host_of(location: str) -> str:
    text = location.strip().lower()
    if "://" in text:
        return urlsplit(text).hostname or ""
    return text.split("/")[0].split(":")[0]


def _open_issues(db: Session, app: App) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .where(
                Finding.app_id == app.id,
                Finding.status == "open",
                Finding.severity.in_(tuple(places.TONES)),
                Finding.category != "speed",
                Finding.check_id.not_in(NOT_ISSUES),
            )
            .order_by(Finding.id)
        )
    )


def _worst_issue(issues: list[Finding]) -> Finding | None:
    return max(issues, key=lambda f: places.RANK[places.TONES[f.severity]], default=None)


def _answers(name: sn.Name) -> bool:
    """Live when a probe ran; without one, a name with an address is taken as answering."""
    return name.live is True or (name.live is None and name.dns == "resolves")


def _label(host: str, domain: str) -> str:
    return host[: -len(domain) - 1] if host.endswith("." + domain) else host


def _name_words(name: sn.Name, app: App, issues: list[Finding]) -> str:
    if issues:
        return issues[0].title if len(issues) == 1 else f"{len(issues)} open issues"
    if name.host == app.host:
        return "This app"
    if name.live is None:
        return "Not tested" if name.dns != "gone" else "No longer in DNS"
    return "Answers" if name.live else "No answer"


def _fold_details(hosts: list[str], domain: str, prefix: str) -> list[dict[str, Any]]:
    rows = [
        {
            "id": f"{prefix}:{h}",
            "title": _label(h, domain),
            "note": "",
            "tone": "",
            "finding_id": None,
        }
        for h in hosts[: places.MAX_DETAILS]
    ]
    left = len(hosts) - len(rows)
    if left > 0:
        more = {
            "title": f"and {left} more in the table",
            "note": "",
            "tone": "",
            "finding_id": None,
        }
        rows.append({"id": f"{prefix}:more", **more})
    return rows


def _place(g: Graph, db: Session, target: sn.Target, src: sn.Sources) -> str:
    node_id = f"place:{target.key}"
    if node_id in g.nodes:
        return node_id
    more: dict[str, Any] = {"subtitle": target.detail}
    if target.kind == sn.SERVER and target.server_id is not None:
        server = next(s for s in src.servers.values() if s.id == target.server_id)
        tone, details = places.server_details(db, server, src.audits.get(server.id))
        more |= {"tone": tone, "details": details, "link": f"/servers/{server.id}"}
    elif target.kind in (sn.ADDRESS, sn.MISSING):
        more["mono"] = True
    return g.node(node_id, "server", target.kind, target.label, **more)


def _front(g: Graph, name: sn.Name) -> str:
    front = name.front
    node_id = f"front:{front.kind}:{front.label}:{name.target.key}"
    unknown = front.kind == sn.UNKNOWN
    return g.node(
        node_id,
        "front",
        front.kind,
        "Not checked" if unknown else front.label,
        subtitle=front.detail,
        slot=front.kind in SLOTS,
        tone="muted" if unknown else "",
    )


def _route(g: Graph, db: Session, from_id: str, name: sn.Name, src: sn.Sources, tone: str) -> None:
    """Lines from a name (or a fold of names) to its place, through what stands in front."""
    target = name.target
    if target.kind == sn.NOWHERE:
        return
    place = _place(g, db, target, src)
    if target.kind == sn.MISSING:
        # Nothing stands in front of a name that points at nothing: the line goes straight there.
        g.edge(from_id, place, tone if tone in PROBLEM else "warning", "dashed")
        return
    front = _front(g, name)
    g.edge(from_id, front)
    g.edge(front, place)


def _ports(g: Graph, place: str, ports: list[places.Port] | None) -> None:
    if ports is None:
        slot = g.node(f"{place}:ports", "answers", "unread", "Not checked", slot=True, tone="muted")
        g.edge(place, slot)
        return
    # Problems first, so the fold never hides one.
    ranked = sorted(ports, key=lambda p: (-places.RANK.get(p.tone, 0), p.port))
    for port in ranked[:MAX_PORTS]:
        node = g.node(
            f"{place}:{port.port}",
            "answers",
            "port",
            port.title,
            subtitle=port.seen_by,
            tone=port.tone,
            mono=True,
            finding_id=port.finding_id,
        )
        g.edge(place, node, port.tone if port.tone in PROBLEM else "neutral")
    rest = ranked[MAX_PORTS:]
    if rest:
        details = [
            {
                "id": f"{place}:{p.port}",
                "title": p.title,
                "note": p.seen_by,
                "tone": "",
                "finding_id": None,
            }
            for p in rest
        ]
        fold = g.node(
            f"{place}:more", "answers", "fold", f"+ {len(rest)} ports", details=details, mono=True
        )
        g.edge(place, fold)


def _parts(
    data: dict[str, Any] | None, at: datetime | None, src: sn.Sources, has_server: bool
) -> list[dict[str, Any]]:
    def part(
        part_id: str, label: str, read: bool, as_of: datetime | None = None, note: str = ""
    ) -> dict[str, Any]:
        return {
            "id": part_id,
            "label": label,
            "state": "read" if read else "not_checked",
            "as_of": as_of if read else None,
            "note": note,
        }

    data = data or {}
    ran = bool(data)
    dns = data.get("dns") or {}
    front_read = [t for t in src.read_at.values() if t is not None]
    audits = [a.finished_at for a in src.audits.values() if a.finished_at is not None]
    ports_note = "" if data.get("known_holes_checked", True) else "This app's own address only."
    unread = int(dns.get("unchecked") or 0)
    return [
        part("names", "Names", ran, at),
        part(
            "dns",
            "Where names point",
            sn.stored(data) is not None,
            at,
            f"{unread} couldn't be read." if unread else "",
        ),
        part("probe", "Which names answer", bool(data.get("probed")), at),
        part("ports", "Open ports", isinstance(data.get("looks"), list), at, ports_note),
        part("front", "Firewalls and proxies", bool(front_read), max(front_read, default=None)),
        part(
            "servers",
            "Servers",
            has_server and bool(audits),
            max(audits, default=None),
            "" if cloud_mode.host_checks_allowed() else "Seen from outside only.",
        ),
    ]


def build(db: Session, app: App) -> dict[str, Any]:
    result = latest_result(db, app.id, SOURCE)
    src = sn.sources(db)
    if result is None or not app.host:
        return {
            "checked": False,
            "domain": app.host or "",
            "as_of": None,
            "nodes": [],
            "edges": [],
            "parts": _parts(None, None, src, False),
            "counts": {"names": 0, "places": 0, "ports": 0, "problems": 0},
        }
    data = result.data
    domain = str(data.get("domain") or app.host)
    rows = sn.stored(data)
    if rows is None:
        rows = [{"host": h} for h in data.get("subdomains") or []]
    names = sn.read(rows, src)
    urls = {str(r.get("host")): str(r.get("url") or "") for r in rows}
    findings = _open_issues(db, app)
    by_host: dict[str, list[Finding]] = {}
    for f in findings:
        by_host.setdefault(_host_of(f.location), []).append(f)
    for issues in by_host.values():
        issues.sort(key=lambda f: -places.RANK[places.TONES[f.severity]])

    g = Graph()
    root = g.node(
        "domain", "domain", "domain", domain, mono=True, subtitle=_count(len(names), "name")
    )
    shown, quiet = _split(names, app, by_host)
    folds = _fold_by_place(shown, app, by_host)
    at_place: dict[str, list[sn.Name]] = {}
    for name in shown:
        issues = by_host.get(name.host, [])
        top = _worst_issue(issues)
        tone = places.TONES[top.severity] if top else ("ok" if name.live else "muted")
        node = g.node(
            f"name:{name.host}",
            "names",
            "name",
            _label(name.host, domain),
            subtitle=_name_words(name, app, issues),
            tone=tone,
            mono=True,
            finding_id=top.id if top else None,
        )
        g.edge(root, node)
        _route(g, db, node, name, src, tone)
        at_place.setdefault(name.target.key, []).append(name)
    for key, group in folds.items():
        hosts = [n.host for n in group]
        fold = g.node(
            f"fold:{key}",
            "names",
            "fold",
            f"+ {_count(len(group), 'name')}",
            subtitle="Nothing found",
            tone="ok" if all(n.live for n in group) else "muted",
            details=_fold_details(hosts, domain, f"fold:{key}"),
        )
        g.edge(root, fold)
        _route(g, db, fold, group[0], src, "")
        at_place.setdefault(key, []).extend(group)
    if quiet:
        fold = g.node(
            "fold:quiet",
            "names",
            "fold",
            f"+ {_count(len(quiet), 'name')}",
            subtitle="Unused",
            tone="muted",
            details=_fold_details([n.host for n in quiet], domain, "fold:quiet"),
        )
        g.edge(root, fold)

    looks = {
        str(row.get("ip")): [int(p) for p in row["ports"]]
        for row in data.get("looks") or []
        if isinstance(row.get("ports"), list)
    }
    looked_by = "Shodan" if data.get("ports_seen_by", "shodan") == "shodan" else "SecFlash"
    issues_by_port = places.port_issues(findings)
    has_server = False
    for key, group in at_place.items():
        target = group[0].target
        if target.kind in (sn.NOWHERE, sn.MISSING):
            if target.kind == sn.MISSING:
                _mark_missing(g, f"place:{key}", by_host, group)
            continue
        audit = src.audits.get(target.server_id) if target.server_id is not None else None
        has_server = has_server or target.kind == sn.SERVER
        ports = places.ports_at(target, group, urls, looks, looked_by, audit, issues_by_port)
        _ports(g, f"place:{key}", ports)

    nodes = list(g.nodes.values())
    return {
        "checked": True,
        "domain": domain,
        "as_of": result.at,
        "nodes": nodes,
        "edges": list(g.edges.values()),
        "parts": _parts(data, result.at, src, has_server),
        "counts": {
            "names": len(names),
            "places": sum(1 for n in nodes if n["column"] == "server" and n["kind"] != sn.MISSING),
            "ports": sum(1 for n in nodes if n["kind"] == "port"),
            "problems": sum(1 for n in nodes if n["tone"] in PROBLEM),
        },
    }


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _split(
    names: list[sn.Name], app: App, by_host: dict[str, list[Finding]]
) -> tuple[list[sn.Name], list[sn.Name]]:
    """(names drawn as their own box, names that don't answer and have no issue). The drawn ones
    come worst first, then the app's own address, then by name."""
    shown: list[sn.Name] = []
    quiet: list[sn.Name] = []
    for name in names:
        own = name.host == app.host
        (shown if own or name.host in by_host or _answers(name) else quiet).append(name)

    def order(name: sn.Name) -> tuple[int, bool, str]:
        top = _worst_issue(by_host.get(name.host, []))
        rank = places.RANK[places.TONES[top.severity]] if top else 0
        return (-rank, name.host != app.host, name.host)

    return sorted(shown, key=order), sorted(quiet, key=lambda n: n.host)


def _fold_by_place(
    shown: list[sn.Name], app: App, by_host: dict[str, list[Finding]]
) -> dict[str, list[sn.Name]]:
    """Past MAX_FINE_NAMES fine names, each place keeps KEEP_PER_PLACE of them as boxes and the
    rest fold into one box per place. Removes the folded ones from `shown`."""
    fine = [n for n in shown if n.host != app.host and n.host not in by_host]
    if len(fine) <= MAX_FINE_NAMES:
        return {}
    kept: dict[str, int] = {}
    folds: dict[str, list[sn.Name]] = {}
    for name in fine:
        key = name.target.key or "nowhere"
        kept[key] = kept.get(key, 0) + 1
        if kept[key] > KEEP_PER_PLACE:
            folds.setdefault(key, []).append(name)
    folded = {n.host for group in folds.values() for n in group}
    shown[:] = [n for n in shown if n.host not in folded]
    return folds


def _mark_missing(
    g: Graph, place: str, by_host: dict[str, list[Finding]], group: list[sn.Name]
) -> None:
    """The box of a CNAME target that doesn't exist carries the issue of the name pointing at it."""
    issues = [f for n in group for f in by_host.get(n.host, []) if "dangling" in f.check_id]
    top = _worst_issue(issues)
    g.nodes[place]["tone"] = places.TONES[top.severity] if top else "warning"
    g.nodes[place]["finding_id"] = top.id if top else None
