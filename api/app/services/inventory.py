"""The package lists of the Inventory page: an app's dependencies (its repo's SBOM and the libraries
its pages load, one row per package and version) and a server's packages, each with its open
threats, the newest public version, the health score (while the package health lookup is on) and
search, filter and paging. Reads only what the scans, the threat sync, the daily newest-version
check and the package health lookup stored; nothing here reaches out.
Uses: app.models, app.services (check_results, inventory_sbom, package_health, schedules, threats),
worker.jobs.security.retire (version_lt).
Used by: app.routes.inventory, app.services.inventory_lists, app.mcptools.inventory.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.models import App, InventoryItem, PackageLatest, Server, Threat, ThreatMatch
from app.services import inventory_sbom, package_health, schedules
from app.services.check_results import latest_result
from app.services.inventory_sbom import Facts
from app.services.threats import APP_SOURCES, LINK, OPEN, threat_code
from worker.jobs.security.retire import version_lt

SERVER_SOURCES = ("server_package", "os")
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "unknown")
_FOUND_IN = {"app_sbom": "code", "app_frontend": "site"}
Key = tuple[str, str, str]


def _worst(severity: str) -> int:
    return _SEVERITY_ORDER.index(severity) if severity in _SEVERITY_ORDER else 5


@dataclass
class Row:
    ecosystem: str
    name: str
    version: str
    exposure: str
    latest: str = ""
    registry_licence: str = ""  # what the registry lists for this exact version
    purl: str = ""
    found_in: set[str] = field(default_factory=set)
    threats: list[dict[str, Any]] = field(default_factory=list)
    health: dict[str, Any] | None = None

    @property
    def low_health(self) -> bool:
        score = self.health.get("score") if self.health else None
        return score is not None and score < package_health.LOW

    @property
    def outdated(self) -> bool:
        return bool(self.latest and self.version) and version_lt(self.version, self.latest)


def _threats(
    db: Session, sources: Sequence[str], source_id: int
) -> dict[Key, list[dict[str, Any]]]:
    """Open threats per package version, worst first, each threat once."""
    found = db.execute(
        select(ThreatMatch, Threat)
        .join(Threat, Threat.id == ThreatMatch.threat_id)
        .where(
            ThreatMatch.source_type.in_(sources),
            ThreatMatch.source_id == source_id,
            ThreatMatch.state.in_(OPEN),
        )
    )
    out: dict[Key, dict[str, dict[str, Any]]] = defaultdict(dict)
    for match, threat in found:
        key = (match.ecosystem, match.name, match.version)
        out[key].setdefault(
            threat.ref,
            {
                "ref": threat.ref,
                "code": threat_code(threat.kind, [match]),
                "severity": threat.severity,
                "exploited": threat.exploited,
                "state": match.state,
                "fixed_version": match.fixed_version,
                "link": f"{LINK}{threat.ref}",
            },
        )
    return {
        key: sorted(
            rows.values(),
            key=lambda t: (not t["exploited"], _worst(t["severity"]), t["ref"]),
        )
        for key, rows in out.items()
    }


def _rows(db: Session, sources: Sequence[str], source_id: int) -> list[Row]:
    """One row per package version; a package shipped by any source counts as shipped. Packages
    with a threat come first, worst first, then what's shipped, then by name."""
    found = db.execute(
        select(InventoryItem, PackageLatest.latest, PackageLatest.licences)
        .outerjoin(
            PackageLatest,
            and_(
                PackageLatest.ecosystem == InventoryItem.ecosystem,
                PackageLatest.name == InventoryItem.name,
            ),
        )
        .where(InventoryItem.source_type.in_(sources), InventoryItem.source_id == source_id)
    )
    rows: dict[Key, Row] = {}
    for item, latest, licences in found:
        key = (item.ecosystem, item.name, item.version)
        licence = str((licences or {}).get(item.version) or "")
        row = rows.setdefault(
            key,
            Row(item.ecosystem, item.name, item.version, item.exposure, latest or "", licence),
        )
        row.purl = row.purl or item.purl
        if item.exposure != "dev":
            row.exposure = item.exposure
        if item.source_type in _FOUND_IN:
            row.found_in.add(_FOUND_IN[item.source_type])
    threats = _threats(db, sources, source_id)
    for key, row in rows.items():
        row.threats = threats.get(key, [])
    return sorted(
        rows.values(),
        key=lambda r: (
            not r.threats,
            min((_worst(t["severity"]) for t in r.threats), default=9),
            r.exposure == "dev",
            r.name.lower(),
            r.version,
        ),
    )


def _matches(row: Row, chosen: str) -> bool:
    if chosen == "threat":
        return bool(row.threats)
    if chosen == "outdated":
        return row.outdated
    if chosen == "dev":
        return row.exposure == "dev"
    if chosen == "low_health":
        return row.low_health
    return True


def _out(row: Row, facts: dict[str, Facts]) -> dict[str, Any]:
    fact = facts.get(row.purl, Facts())
    return {
        "ecosystem": row.ecosystem,
        "name": row.name,
        "version": row.version,
        "latest": row.latest,
        "outdated": row.outdated,
        "exposure": row.exposure,
        "direct": fact.direct,
        "licence": fact.licence or row.registry_licence,
        "licence_from_registry": bool(row.registry_licence and not fact.licence),
        "found_in": sorted(row.found_in),
        "threats": row.threats,
        "health": row.health,
    }


def _page(
    rows: list[Row],
    facts: dict[str, Facts],
    *,
    q: str,
    chosen: str,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    needle = q.strip().lower()
    found = [r for r in rows if needle in r.name.lower()] if needle else rows
    kept = [r for r in found if _matches(r, chosen)]
    return {
        "items": [_out(r, facts) for r in kept[offset : offset + limit]],
        "total": len(kept),
        "counts": {
            "all": len(found),
            "threat": sum(1 for r in found if r.threats),
            "outdated": sum(1 for r in found if r.outdated),
            "dev": sum(1 for r in found if r.exposure == "dev"),
            "low_health": sum(1 for r in found if r.low_health),
        },
        "latest_ready": any(r.latest for r in rows),
    }


def dependencies(
    db: Session, app: App, *, q: str = "", chosen: str = "all", limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    facts, scanned = inventory_sbom.read_facts(db, app)
    rows = _rows(db, APP_SOURCES, app.id)
    # Scores show only while the lookup is on: off, nothing is sent and old answers stay hidden.
    health_on = package_health.is_on(db)
    if health_on:
        scores = package_health.scores(db, {(r.ecosystem, r.name) for r in rows})
        for row in rows:
            row.health = scores.get((row.ecosystem, row.name))
    page = _page(rows, facts, q=q, chosen=chosen, limit=limit, offset=offset)
    # With the check turned off the answers only get older, so they stop showing.
    on = schedules.every(db, schedules.LATEST) is not None
    return {
        **page,
        "code_scanned": scanned,
        "latest_ready": page["latest_ready"] and on,
        "not_read": not_read(db, app),
        "health_ready": health_on and any(r.health for r in rows),
        "health_at": package_health.last_at(db) if health_on else "",
    }


def not_read(db: Session, app: App) -> list[dict[str, Any]]:
    """Folders the newest code scan found with packages but no lockfile (an older scan: none)."""
    row = latest_result(db, app.id, "code_scan")
    found = (row.data or {}).get("not_read") if row is not None else None
    return [f for f in found if isinstance(f, dict)] if isinstance(found, list) else []


def dependency_count(db: Session, app: App) -> int:
    """How many rows Dependencies has, without its joins."""
    return (
        db.scalar(
            select(
                func.count(
                    func.distinct(
                        InventoryItem.ecosystem
                        + ":"
                        + InventoryItem.name
                        + "@"
                        + InventoryItem.version
                    )
                )
            ).where(InventoryItem.source_type.in_(APP_SOURCES), InventoryItem.source_id == app.id)
        )
        or 0
    )


def server_packages(
    db: Session,
    server: Server,
    *,
    q: str = "",
    chosen: str = "all",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    rows = _rows(db, SERVER_SOURCES, server.id)
    page = _page(rows, {}, q=q, chosen=chosen, limit=limit, offset=offset)
    return {**page, "code_scanned": False}


def stack_packages(db: Session, app: App) -> list[tuple[str, str, str, str]]:
    """(ecosystem, name, version, exposure) of the app's repo packages, for the Tech stack list."""
    rows = db.execute(
        select(
            InventoryItem.ecosystem,
            InventoryItem.name,
            InventoryItem.version,
            InventoryItem.exposure,
        ).where(InventoryItem.source_type == "app_sbom", InventoryItem.source_id == app.id)
    )
    return [(r[0], r[1], r[2], r[3]) for r in rows]
