"""Threats grouped by what to do: one row per package to update, not one per advisory. A row has
the package, the installed version, the version that closes the most advisories, how many it
closes, how many are exploited in the wild, the worst severity, the command and where the package
is installed, ranked exploited first, then severity, then how many. Packages with nothing to
update to are their own view ("no_fix"); "fixed" lists the packages whose matches all closed. The
advisories of one package come as their own paged list, worst first.
Uses: app.models, app.services.threats, core.codes, worker.jobs.security.retire (version order).
Used by: app.routes.threats, app.mcptools.threats, app.services.threats (summary counts).
"""

from collections import defaultdict
from functools import cmp_to_key
from typing import Any

from sqlalchemy.orm import Session

from app.models import Threat, ThreatMatch
from app.services import threats
from app.services.threats import AFFECTS, FIXED, MAY_AFFECT, OPEN
from core.codes import by_code
from worker.jobs.security.retire import version_lt

UPDATE, NO_FIX = "update", "no_fix"
VIEWS = (UPDATE, NO_FIX, FIXED)
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
MAX_PAGE = 200
Pair = tuple[Threat, ThreatMatch]
Key = tuple[str, str]  # (ecosystem, package name)
Rows = list[tuple[Threat, str, list[ThreatMatch]]]


def _compare(a: str, b: str) -> int:
    return -1 if version_lt(a, b) else 1 if version_lt(b, a) else 0


def _highest(versions: set[str]) -> str:
    return max(versions, key=cmp_to_key(_compare)) if versions else ""


def _worst(found: set[str]) -> str:
    return next((s for s in SEVERITIES if s in found), "unknown")


def _groups(
    db: Session, project_id: int | None, rows: Rows | None = None, app_id: int | None = None
) -> dict[Key, list[Pair]]:
    """Matches by package. `rows` is state_rows' answer when the caller already has it."""
    out: dict[Key, list[Pair]] = defaultdict(list)
    found = rows if rows is not None else threats.state_rows(db, project_id, app_id)
    for threat, _, matches in found:
        for m in matches:
            out[(m.ecosystem, m.name)].append((threat, m))
    return out


def _view(pairs: list[Pair]) -> str:
    """Where a package belongs: something to do (update or remove), nothing to update to yet, or
    every match closed."""
    live = [(t, m) for t, m in pairs if m.state in OPEN]
    if not live:
        return FIXED
    if any(m.fixed_version or t.kind == "malicious" for t, m in live):
        return UPDATE
    return NO_FIX


def _shown(pairs: list[Pair], view: str) -> list[Pair]:
    """The matches a view is about: the open ones, or all of a package that is fixed."""
    return pairs if view == FIXED else [(t, m) for t, m in pairs if m.state in OPEN]


def _rank(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        -row["exploited"],
        SEVERITIES.index(row["severity"]),
        -row["advisories"],
        row["name"],
    )


def _row(
    key: Key, pairs: list[Pair], view: str, names: dict[tuple[bool, int], str]
) -> dict[str, Any]:
    ecosystem, name = key
    by_threat: dict[int, list[Pair]] = defaultdict(list)
    for t, m in pairs:
        by_threat[t.id].append((t, m))
    found = {t.id: t for t, _ in pairs}
    fixes = {m.fixed_version for _, m in pairs if m.fixed_version}
    target = _highest(fixes)
    fixable = sum(1 for rows in by_threat.values() if any(m.fixed_version for _, m in rows))
    malicious = any(t.kind == "malicious" for t in found.values())
    where: dict[tuple[str, int, str], ThreatMatch] = {}
    for _, m in pairs:
        where.setdefault((m.source_type, m.source_id, m.version), m)
    versions = sorted({m.version for m in where.values()})
    kind = "malicious" if malicious else next(iter(found.values())).kind
    code = threats.threat_code(kind, [m for _, m in pairs])
    entry = by_code(code)
    commands = []
    for m in where.values():
        probe = ThreatMatch(
            source_type=m.source_type,
            ecosystem=ecosystem,
            name=name,
            version=m.version,
            state=MAY_AFFECT if all(x.state == MAY_AFFECT for _, x in pairs) else AFFECTS,
            fixed_version=target,
        )
        text = threats.fix_text(kind, probe)
        if text not in commands:
            commands.append(text)
    epss = [t.epss for t in found.values() if t.epss is not None]
    counts = {s: sum(1 for t in found.values() if t.severity == s) for s in SEVERITIES}
    return {
        "ecosystem": ecosystem,
        "name": name,
        "view": view,
        "code": code,
        # What kind of hole, in the code's own words ("Known hole in a server package").
        "kind_title": entry.name if entry else "",
        "malicious": malicious,
        # The one installed version, or "" when the sources run different ones (see where).
        "version": versions[0] if len(versions) == 1 else "",
        "fixed_version": target,
        "advisories": len(found),
        # How many advisories updating to fixed_version closes, and how many have no fix yet.
        "closes": fixable,
        "no_fix": 0 if malicious else len(found) - fixable,
        "exploited": sum(1 for t in found.values() if t.exploited),
        "may_affect": sum(
            1 for rows in by_threat.values() if all(m.state == MAY_AFFECT for _, m in rows)
        ),
        "severity": _worst({t.severity for t in found.values()}),
        "severities": {s: n for s, n in counts.items() if n},
        "epss_percent": round(max(epss) * 100, 2) if epss else None,
        "fix": commands[0] if commands else "",
        "fixes": commands,
        "where": [
            {
                "source_type": m.source_type,
                "source_id": m.source_id,
                "source_name": names.get((m.source_type in threats.APP_SOURCES, m.source_id), ""),
                "href": threats.source_href(m),
                "version": m.version,
                "exposure": m.exposure,
            }
            for m in where.values()
        ],
        "exposed_since": min((m.first_seen_at for _, m in pairs), default=None),
        "fixed_at": max((m.fixed_at for _, m in pairs if m.fixed_at), default=None)
        if view == FIXED
        else None,
    }


def _page(rows: list[Any], limit: int, offset: int) -> list[Any]:
    start = max(0, offset)
    return rows[start : start + max(1, min(limit, MAX_PAGE))]


def counts(
    db: Session,
    project_id: int | None = None,
    rows: Rows | None = None,
    *,
    app_id: int | None = None,
) -> dict[str, int]:
    """How many packages each view holds, and how many advisories the packages to update carry."""
    out = dict.fromkeys(VIEWS, 0)
    advisories: set[int] = set()
    for pairs in _groups(db, project_id, rows, app_id).values():
        view = _view(pairs)
        out[view] += 1
        if view == UPDATE:
            advisories |= {t.id for t, m in pairs if m.state in OPEN}
    return {**out, "update_advisories": len(advisories)}


def packages(
    db: Session,
    *,
    view: str = UPDATE,
    project_id: int | None = None,
    app_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """One page of the packages in a view, the ones to act on first on top. total counts them
    all; advisories is how many advisories they carry between them."""
    picked = {
        key: _shown(pairs, view)
        for key, pairs in _groups(db, project_id, app_id=app_id).items()
        if _view(pairs) == view
    }
    names = threats.names_of(db, [m for pairs in picked.values() for _, m in pairs])
    rows = sorted((_row(key, pairs, view, names) for key, pairs in picked.items()), key=_rank)
    return {
        "view": view,
        "total": len(rows),
        "advisories": len({t.id for pairs in picked.values() for t, _ in pairs}),
        "limit": max(1, min(limit, MAX_PAGE)),
        "offset": max(0, offset),
        "items": _page(rows, limit, offset),
    }


def _advisory(threat: Threat, matches: list[ThreatMatch]) -> dict[str, Any]:
    live = [m for m in matches if m.state in OPEN]
    rows = live or matches
    fixed = _highest({m.fixed_version for m in rows if m.fixed_version})
    return {
        "id": threat.id,
        "ref": threat.ref,
        "link": f"{threats.LINK}{threat.ref}",
        "cves": threat.cves,
        "kind": threat.kind,
        "state": threats.state_of(matches),
        "severity": threat.severity,
        "exploited": threat.exploited,
        "exploited_on": threat.exploited_on,
        "epss_percent": round(threat.epss * 100, 2) if threat.epss is not None else None,
        "no_fix": bool(live) and threat.kind != "malicious" and not fixed,
        "fixed_version": fixed,
        "summary": threats.short_text(threat.title, threat.ref),
        "text": threat.title,
        "exposed_since": min((m.first_seen_at for m in live), default=None),
        "first_seen_at": threat.first_seen_at,
        "fixed_at": max((m.fixed_at for m in matches if m.fixed_at), default=None),
    }


def advisories(
    db: Session,
    *,
    ecosystem: str,
    name: str,
    project_id: int | None = None,
    app_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """The advisories of one package, worst first: exploited, then severity, then EPSS. The open
    ones while the package has any, else the fixed ones."""
    pairs = _groups(db, project_id, app_id=app_id).get((ecosystem, name), [])
    view = _view(pairs) if pairs else FIXED
    by_threat: dict[int, tuple[Threat, list[ThreatMatch]]] = {}
    for t, m in _shown(pairs, view):
        by_threat.setdefault(t.id, (t, []))[1].append(m)
    rows = sorted(
        by_threat.values(),
        key=lambda r: (
            not r[0].exploited,
            SEVERITIES.index(r[0].severity) if r[0].severity in SEVERITIES else len(SEVERITIES),
            -(r[0].epss or 0),
            r[0].ref,
        ),
    )
    return {
        "ecosystem": ecosystem,
        "name": name,
        "view": view,
        "total": len(rows),
        "limit": max(1, min(limit, MAX_PAGE)),
        "offset": max(0, offset),
        "items": [_advisory(t, matches) for t, matches in _page(rows, limit, offset)],
    }
