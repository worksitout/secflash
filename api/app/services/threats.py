"""The Threats answers: each threat with its state (Affects you, May affect you, Fixed, Watching),
ranked known exploited, EPSS, severity, exposure; what to run per match; how long you've been
exposed; the summary counts for Home, the digest and MCP (per advisory, and per package to update
from app.services.threat_packages, which groups these rows by what to do).
Uses: app.models, app.services (schedules, threat_packages), core.codes. Used by:
app.routes.threats, app.mcptools.threats, app.services (digest_content, threat_packages),
worker.jobs.threats.
"""

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.orm import Session, defer

from app.models import App, InventoryItem, Server, Threat, ThreatFeed, ThreatMatch
from app.services import schedules
from core.codes import by_code, resolve

AFFECTS = "affects"
MAY_AFFECT = "may_affect"
FIXED = "fixed"
WATCHING = "watching"
STATES = (AFFECTS, MAY_AFFECT, WATCHING, FIXED)
OPEN = (AFFECTS, MAY_AFFECT)
APP_SOURCES = ("app_sbom", "app_frontend")
LINK = "https://osv.dev/vulnerability/"
FEED_LABELS = {
    "kev": "CISA known-exploited list",
    "epss": "EPSS attack likelihood",
    "sync": "Hourly sync",
    "site_list": "The list of malware addresses",
    "vulnrichment": "CISA Vulnrichment notes",
    "metasploit": "Metasploit module list",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
_EXPOSURE_RANK = {"shipped": 2, "server": 1, "dev": 0}
_STATE_RANK = {AFFECTS: 0, MAY_AFFECT: 1, FIXED: 2, WATCHING: 3}
MAX_PAGE = 500  # threats in one answer; offset reaches the rest


def _apt(name: str) -> str:
    if name == "linux" or name.startswith("linux-"):
        return (
            "sudo apt update && sudo apt full-upgrade, then reboot into the new kernel: sudo reboot"
        )
    return "sudo apt update && sudo apt upgrade"


def _command(ecosystem: str, name: str, fixed: str) -> str:
    plain = fixed.removeprefix("v")
    commands = {
        "npm": f"npm install {name}@{plain}",
        "PyPI": f'pip install --upgrade "{name}>={plain}"',
        "Go": f"go get {name}@v{plain} && go mod tidy",
        "RubyGems": f"bundle update {name}",
        "crates.io": f"cargo update -p {name}",
        "Packagist": f"composer update {name}",
        "NuGet": f"dotnet add package {name} --version {plain}",
        "Pub": f"dart pub upgrade {name}",
        "Hex": f"mix deps.update {name}",
    }
    return commands.get(ecosystem, f"Update {name} to {fixed} or later.")


SHORT = 160  # an advisory's first sentence is shown on its row only when it fits whole


def short_text(title: str, ref: str) -> str:
    """An advisory's own words for its row: its first sentence when that fits whole, else
    nothing (the full text is in the advisory). Never a sentence cut in the middle."""
    text = (title or "").strip()
    if not text or text == ref:
        return ""
    first = text.split(". ")[0].strip()
    return first.rstrip(".") if len(first) <= SHORT else ""


def fix_text(kind: str, match: ThreatMatch) -> str:
    """What to do about one match, as a command where there is one."""
    name, fixed = match.name, match.fixed_version
    if kind == "malicious":
        return f"Remove {name}, then rotate every secret the machines that installed it could read."
    if match.state == MAY_AFFECT and not fixed:
        return f"Check which versions the advisory covers, and update {name} if yours is one."
    if match.source_type == "server_package":
        return _apt(name) if fixed else f"No fixed version yet: keep {name} on the watch list."
    if not fixed:
        return f"No fixed version yet: check the advisory and whether {name} can be replaced."
    if match.source_type == "app_frontend":
        return f"Update {name} to {fixed} or later in your bundle or the tag that loads it."
    return _command(match.ecosystem, name, fixed)


def threat_code(kind: str, matches: Iterable[ThreatMatch]) -> str:
    """The SF-THR code of a threat, from what it is and what it touches."""
    types = {m.source_type for m in matches}
    if kind == "malicious":
        check = "threat.malicious"
    elif not types:
        check = "threat.watching"
    elif kind == "product":
        check = "threat.product"
    elif "app_sbom" in types:
        check = "threat.package"
    elif "app_frontend" in types:
        check = "threat.frontend"
    else:
        check = "threat.server"
    code = resolve(check)
    return code.code if code else ""


def names_of(db: Session, matches: Iterable[ThreatMatch]) -> dict[tuple[bool, int], str]:
    """(is an app, id) -> the name of each app and server these matches are on."""
    wanted = {(m.source_type in APP_SOURCES, m.source_id) for m in matches}
    apps = [i for is_app, i in wanted if is_app]
    servers = [i for is_app, i in wanted if not is_app]
    out: dict[tuple[bool, int], str] = {}
    if apps:
        for row in db.execute(select(App.id, App.name).where(App.id.in_(apps))):
            out[(True, row[0])] = row[1]
    if servers:
        for row in db.execute(select(Server.id, Server.name).where(Server.id.in_(servers))):
            out[(False, row[0])] = row[1]
    return out


def source_names(db: Session, matches: Iterable[ThreatMatch]) -> list[str]:
    """The apps and servers these matches are on, each once."""
    rows = list(matches)
    names = names_of(db, rows)
    found = {names.get((m.source_type in APP_SOURCES, m.source_id), "") for m in rows}
    return sorted(n for n in found if n)


def state_of(matches: list[ThreatMatch]) -> str:
    states = {m.state for m in matches}
    for state in (AFFECTS, MAY_AFFECT, FIXED):
        if state in states:
            return state
    return WATCHING


def _rank(threat: Threat, state: str, matches: list[ThreatMatch]) -> tuple[Any, ...]:
    """Sort key: open before closed, then known exploited, EPSS, severity, exposure."""
    return (
        _STATE_RANK[state],
        not threat.exploited,
        -(threat.epss or 0),
        -_SEVERITY_RANK.get(threat.severity, 0),
        -max((_EXPOSURE_RANK.get(m.exposure, 0) for m in matches), default=0),
        threat.ref,
    )


def source_href(m: ThreatMatch) -> str:
    """The dashboard page of the app or server a match is on."""
    is_app = m.source_type in APP_SOURCES
    return f"/apps/{m.source_id}/overview" if is_app else f"/servers/{m.source_id}"


def _match_out(
    threat: Threat, m: ThreatMatch, names: dict[tuple[bool, int], str]
) -> dict[str, Any]:
    is_app = m.source_type in APP_SOURCES
    return {
        "source_type": m.source_type,
        "source_id": m.source_id,
        "source_name": names.get((is_app, m.source_id), ""),
        "href": source_href(m),
        "ecosystem": m.ecosystem,
        "name": m.name,
        "version": m.version,
        "exposure": m.exposure,
        "state": m.state,
        "fixed_version": m.fixed_version,
        "fix": fix_text(threat.kind, m),
        "first_seen_at": m.first_seen_at,
        "fixed_at": m.fixed_at,
    }


def _threat_out(
    threat: Threat, matches: list[ThreatMatch], names: dict[tuple[bool, int], str]
) -> dict[str, Any]:
    state = state_of(matches)
    open_rows = [m for m in matches if m.state in OPEN]
    malicious = threat.kind == "malicious"
    code = threat_code(threat.kind, matches)
    entry = by_code(code)
    return {
        "id": threat.id,
        "ref": threat.ref,
        "code": code,
        # The code's plain explanation of what this kind of threat means.
        "why": entry.preset.why if entry and entry.preset else "",
        "kind": threat.kind,
        "title": threat.title,
        # For the row: the first sentence when it fits whole, else empty.
        "summary": short_text(threat.title, threat.ref),
        # What kind of threat it is, in the code's own words.
        "kind_title": entry.name if entry else "",
        "state": state,
        "severity": threat.severity,
        "exploited": threat.exploited,
        "exploited_on": threat.exploited_on,
        "epss_percent": round(threat.epss * 100, 2) if threat.epss is not None else None,
        "link": f"{LINK}{threat.ref}",
        "cves": threat.cves,
        # A malicious package has nothing to wait for: the answer is to remove it.
        "no_fix": bool(open_rows) and not malicious and not any(m.fixed_version for m in open_rows),
        "exposed_since": min((m.first_seen_at for m in open_rows), default=None),
        "first_seen_at": threat.first_seen_at,
        "fixed_at": max((m.fixed_at for m in matches if m.fixed_at), default=None),
        "matches": [
            _match_out(threat, m, names)
            for m in sorted(matches, key=lambda x: (x.state != AFFECTS, x.state, x.id))
        ],
    }


def _in_scope(db: Session, project_id: int | None, app_id: int | None = None) -> set[int] | None:
    """The apps of a project, or the one app asked for (none when it isn't in that project);
    None for every project."""
    if project_id is None and app_id is None:
        return None
    q = select(App.id)
    if project_id is not None:
        q = q.where(App.project_id == project_id)
    if app_id is not None:
        q = q.where(App.id == app_id)
    return set(db.scalars(q))


def _visible(db: Session, apps: set[int] | None, servers: bool = True) -> ColumnElement[bool]:
    """WHERE part for the matches this reader may see. With a project, its apps' and every
    server's (servers have no project); with one app (`servers` off), that app's only. A match
    has no foreign key to its app, so app.visibility can't hide it: the matches of an app in Trash
    or archived are left out here, until the hourly sync removes them."""
    seen = apps if apps is not None else set(db.scalars(select(App.id)))
    on_app = and_(ThreatMatch.source_type.in_(APP_SOURCES), ThreatMatch.source_id.in_(seen))
    return or_(ThreatMatch.source_type.not_in(APP_SOURCES), on_app) if servers else on_app


def _matches(
    db: Session, apps: set[int] | None, servers: bool = True
) -> dict[int, list[ThreatMatch]]:
    """The visible matches, by threat."""
    out: dict[int, list[ThreatMatch]] = defaultdict(list)
    for m in db.scalars(select(ThreatMatch).where(_visible(db, apps, servers))):
        out[m.threat_id].append(m)
    return out


def state_rows(
    db: Session, project_id: int | None, app_id: int | None = None
) -> list[tuple[Threat, str, list[ThreatMatch]]]:
    """Every threat with its state and matches. Watching: serious, and nothing matched anywhere
    (a threat touching only another project isn't Watching here, it's left out). The affected
    package lists and aliases stay in the database: only the matcher reads them, and on a server
    with thousands of kernel advisories they are hundreds of megabytes once loaded. So do the
    threats that neither match nor are worth watching: the database picks the ones that can show,
    instead of every threat being loaded to be skipped here."""
    apps = _in_scope(db, project_id, app_id)
    servers = app_id is None
    seen = _matches(db, apps, servers)
    # Touched: matched anywhere (a match in another project's app counts), whoever may see it.
    touched = select(ThreatMatch.threat_id).where(_visible(db, None))
    shown = or_(
        Threat.id.in_(select(ThreatMatch.threat_id).where(_visible(db, apps, servers))),
        and_(Threat.serious.is_(True), Threat.id.not_in(touched)),
    )
    out: list[tuple[Threat, str, list[ThreatMatch]]] = []
    light = (defer(Threat.packages, raiseload=True), defer(Threat.aliases, raiseload=True))
    for threat in db.scalars(select(Threat).where(shown).options(*light)):
        matches = seen.get(threat.id, [])
        out.append((threat, state_of(matches), matches))
    return out


def list_threats(
    db: Session,
    *,
    states: Iterable[str] = (),
    project_id: int | None = None,
    app_id: int | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict[str, Any]:
    """One page of the threats in these states (every state when none is given), best to act on
    first. total counts them all."""
    wanted = set(states) or set(STATES)
    rows = [r for r in state_rows(db, project_id, app_id) if r[1] in wanted]
    rows.sort(key=lambda r: _rank(*r))
    start = max(0, offset)
    capped = rows[start : start + max(1, min(limit, MAX_PAGE))]
    names = names_of(db, [m for _, _, matches in capped for m in matches])  # the page's only
    return {
        "total": len(rows),
        "offset": start,
        "items": [_threat_out(threat, matches, names) for threat, _, matches in capped],
    }


def _feeds(db: Session) -> list[dict[str, Any]]:
    out = []
    for row in db.scalars(select(ThreatFeed).order_by(ThreatFeed.name)):
        label = FEED_LABELS.get(row.name) or f"OSV {row.name.removeprefix('osv:')}"
        out.append(
            {
                "name": row.name,
                "label": label,
                "status": row.status,
                "error": row.error,
                "checked_at": row.checked_at,
                "ok_at": row.ok_at,
                "behind": row.behind,
            }
        )
    return out


def summary(
    db: Session, project_id: int | None = None, app_id: int | None = None
) -> dict[str, Any]:
    """Counts per state, how many open threats are exploited or have no fix, the feeds, and how
    much of the stack is known (nothing known means nothing can match)."""
    rows = state_rows(db, project_id, app_id)
    counts = dict.fromkeys(STATES, 0)
    exploited = no_fix = 0
    for threat, state, matches in rows:
        counts[state] += 1
        if state in OPEN:
            exploited += threat.exploited
            live = [m for m in matches if m.state in OPEN]
            no_fix += threat.kind != "malicious" and not any(m.fixed_version for m in live)
    feeds = _feeds(db)
    sync = next((f for f in feeds if f["name"] == "sync"), None)
    from app.services import threat_packages  # it builds on this module

    return {
        **counts,
        # The same open threats counted by what to do: packages to update (and the advisories
        # they carry), packages with no fix yet, packages fixed.
        "packages": threat_packages.counts(db, project_id, rows, app_id=app_id),
        "exploited": int(exploited),
        "no_fix": int(no_fix),
        "inventory_items": db.scalar(select(func.count()).select_from(InventoryItem)) or 0,
        "last_sync_at": sync["checked_at"] if sync else None,
        "sync_off": schedules.every(db, schedules.THREATS) is None,
        # The job's own row only when it needs saying.
        "feeds": [f for f in feeds if f["name"] != "sync" or f["status"] == "failed"],
    }


def digest_part(db: Session, top: int = 5) -> dict[str, Any]:
    """For the weekly digest: the counts and the threats that waited for it."""
    counts = summary(db)
    items = list_threats(db, states=OPEN, limit=top)["items"]
    return {
        "packages": counts["packages"],
        "affects": counts[AFFECTS],
        "may_affect": counts[MAY_AFFECT],
        "exploited": counts["exploited"],
        "top": [
            {
                "ref": i["ref"],
                "title": i["title"],
                "state": i["state"],
                "exploited": i["exploited"],
            }
            for i in items
        ],
    }
