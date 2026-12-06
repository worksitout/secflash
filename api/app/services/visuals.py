"""The data behind an app's Visuals page. Data paths: the open code issues whose evidence holds a
flow (worker.jobs.code_patterns.flow), as a graph of where request data enters (file and line,
the names read there and the route when the scan kept them, and a kind of data read from those
names, the route or the words of its path), the file it passes through last before the
call, and the kind of dangerous call it reaches. Open issues over time: the open counts each
finished report kept (summary.open_counts, app.services.trends), between two days.
Code by folder is app.services.visual_folders.

paths_graph() and data_kind() are pure; the loaders read the database.
Uses: app.db, app.models, app.services (app_kind, check_results), core.host_facts.
Used by: app.routes.visuals, app.services.visual_folders.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, Scan
from app.services.app_kind import code_source
from app.services.check_results import latest_result
from core.host_facts import is_issue

SEVERITY_RANK = {"critical": 2, "medium": 1, "info": 0}
EDGE_CAP = 60  # lines drawn by default, worst first; the total is still counted
EDGE_MAX = 200  # the most a caller may ask for (the zoomable canvas)
REPORTS_MAX = 200  # report points in one time frame at most, the newest kept
CODE_SCAN = "code_scan"

# Where the data ends up, by the code category of the issue (worker.jobs.code_patterns.rules),
# in the order the column shows them. Anything not named here is Other.
SINKS: tuple[tuple[str, str, frozenset[str]], ...] = (
    ("sql", "Database query", frozenset({"sql", "nosql"})),
    ("shell", "Shell command", frozenset({"shell"})),
    ("path", "File path", frozenset({"path", "archive"})),
    ("request", "Outside request", frozenset({"ssrf"})),
    ("redirect", "Redirect", frozenset({"redirect"})),
    ("page", "Page output", frozenset({"xss"})),
    ("loading", "Code run or object loading", frozenset({"exec"})),
    ("template", "Template", frozenset({"template"})),
    ("other", "Other", frozenset()),
)
SINK_ORDER = {key: i for i, (key, _, _) in enumerate(SINKS)}

# The kind of data that comes in, read from words: first the names of what the source reads (a
# field called password, a query value q; stored on the source step by scans since 2026-11-20),
# then the route it comes in through (/api/login), then the source's path (its folders and file
# name: a route file api/upload/route.ts is where uploads come in), which is all an older scan
# has. The first of those with a match decides, the first kind listed wins; else "other".
KINDS: tuple[tuple[str, frozenset[str]], ...] = (
    (
        "signin",
        frozenset(
            {"password", "passwd", "pwd", "token", "session", "login", "signin", "auth", "otp"}
        ),
    ),
    (
        "personal",
        frozenset({"email", "phone", "name", "username", "address", "bio", "profile"}),
    ),
    ("payment", frozenset({"card", "iban", "payment", "checkout", "billing", "pay"})),
    (
        "files",
        frozenset(
            {"file", "files", "upload", "uploads", "filename", "attachment", "path", "filepath"}
        ),
    ),
    (
        "addresses",
        frozenset(
            {"url", "uri", "link", "redirect", "next", "callback", "host", "href", "webhook"}
        ),
    ),
    ("search", frozenset({"q", "query", "search", "term", "keyword", "keywords"})),
)
# What a stored source step may name: checked again here, whatever an older or odd scan stored.
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,39}", re.A)
ROUTE = re.compile(r"/[A-Za-z0-9_\-./{}\[\]:<>*]{0,79}", re.A)
MAX_NAMES = 3


@dataclass(frozen=True)
class IssueRow:
    id: int
    severity: str
    title: str
    evidence: dict[str, Any]


def sink_of(category: str) -> tuple[str, str]:
    """(group key, label) of the call a code category's data ends up in."""
    for key, label, cats in SINKS:
        if category in cats:
            return key, label
    return SINKS[-1][0], SINKS[-1][1]


def sink_label(group: str) -> str:
    return next(label for key, label, _ in SINKS if key == group)


def _words(path: str) -> set[str]:
    """The lower-case words of a path: folders and file name, camelCase and snake_case split."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", path)
    return {w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w}


def _kind_of(words: set[str]) -> str | None:
    return next((kind for kind, names in KINDS if words & names), None)


def data_kind(path: str, names: Iterable[str] = (), route: str = "") -> str:
    """The kind of data that comes in at a source (KINDS): from the names it reads, else the
    words of its route, else the words of its file's path."""
    stem = path.rsplit(".", 1)[0] if "." in path.rsplit("/", 1)[-1] else path
    for words in (set().union(*map(_words, names)), _words(route), _words(stem)):
        if kind := _kind_of(words):
            return kind
    return "other"


def source_meta(steps: Any) -> tuple[list[str], str]:
    """(names, route) a stored flow's source step carries, each checked; ([], "") when it has
    none (scans before 2026-11-20) or they don't look right."""
    first = steps[0] if isinstance(steps, list) and steps else None
    if not isinstance(first, dict) or first.get("kind") != "source":
        return [], ""
    raw = first.get("names")
    listed = raw if isinstance(raw, list) else []
    names = list(dict.fromkeys(n for n in listed if isinstance(n, str) and NAME.fullmatch(n)))
    route = first.get("route")
    return names[:MAX_NAMES], route if isinstance(route, str) and ROUTE.fullmatch(route) else ""


def _basename(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def _steps(flow: Any) -> list[tuple[str, str, int]]:
    """A stored flow's steps as (kind, file, line); anything malformed is left out."""
    if not isinstance(flow, dict) or not isinstance(flow.get("steps"), list):
        return []
    out: list[tuple[str, str, int]] = []
    for s in flow["steps"]:
        if not isinstance(s, dict):
            continue
        kind, file, line = s.get("kind"), s.get("file"), s.get("line")
        if not isinstance(line, int) or isinstance(line, bool):
            continue
        if kind in ("source", "step", "sink") and isinstance(file, str) and file:
            out.append((str(kind), file, line))
    return out


def _edges(rows: Iterable[IssueRow]) -> list[dict[str, Any]]:
    """One edge per flow of an issue (two flows with the same entry and middle are one), with
    `_line`, the line in the middle file, for the middle box."""
    edges: list[dict[str, Any]] = []
    for row in rows:
        ev = row.evidence if isinstance(row.evidence, dict) else {}
        flows = ev.get("flows")
        if row.severity not in SEVERITY_RANK or not isinstance(flows, list):
            continue
        group, _ = sink_of(str(ev.get("category") or ""))
        seen: set[tuple[str, int, str]] = set()
        for flow in flows:
            steps = _steps(flow)
            if len(steps) < 2:
                continue
            source = next((s for s in steps if s[0] == "source"), steps[0])
            sink = next((s for s in reversed(steps) if s[0] == "sink"), steps[-1])
            between = [s for s in steps if s[0] == "step"]
            middle = between[-1][1] if between else sink[1]
            key = (source[1], source[2], middle)
            if key in seen:
                continue
            seen.add(key)
            names, route = source_meta(flow.get("steps"))
            edges.append(
                {
                    "id": f"{row.id}:{len(seen)}",
                    "finding_id": row.id,
                    "severity": row.severity,
                    "title": row.title,
                    "entry": f"e:{source[1]}:{source[2]}",
                    "middle": f"m:{middle}",
                    "sink": f"s:{group}",
                    "start": f"{source[1]}:{source[2]}",
                    "end": f"{sink[1]}:{sink[2]}",
                    "via": list(dict.fromkeys(s[1] for s in between)),
                    "_line": next((s[2] for s in reversed(between) if s[1] == middle), sink[2]),
                    "_names": names,
                    "_route": route,
                }
            )
    edges.sort(key=lambda e: (-SEVERITY_RANK[e["severity"]], e["finding_id"], e["id"]))
    return edges


def paths_graph(rows: Iterable[IssueRow], cap: int = EDGE_CAP) -> dict[str, Any]:
    """Entries, middles, sinks and the edges between them, worst `cap` edges only.

    The middle is the file of the last step before the call, or the call's own file when the
    data goes straight there. A middle lists the other files its paths pass through (`others`)
    and its lines; an entry carries the names its source reads and its route, when the scan
    stored them, and the kind of data read from those or from its path. An entry with a route
    is labelled with it."""
    edges = _edges(rows)
    shown = edges[:cap]

    def issues(node: str, side: str) -> int:
        return len({e["finding_id"] for e in shown if e[side] == node})

    entries = []
    for node in sorted({e["entry"] for e in shown}):
        file, _, line = node[2:].rpartition(":")
        mine = [e for e in shown if e["entry"] == node]
        names = list(dict.fromkeys(n for e in mine for n in e["_names"]))[:MAX_NAMES]
        route = next((e["_route"] for e in mine if e["_route"]), "")
        entries.append(
            {
                "id": node,
                "file": file,
                "line": int(line),
                "label": route or f"{_basename(file)}:{line}",
                "kind": data_kind(file, names, route),
                "names": names,
                "route": route or None,
                "issues": issues(node, "entry"),
            }
        )
    middles = []
    for node in sorted({e["middle"] for e in shown}):
        mine = [e for e in shown if e["middle"] == node]
        starts = {e["start"].rpartition(":")[0] for e in mine}
        others = {f for e in mine for f in e["via"]} - {node[2:]} - starts
        middles.append(
            {
                "id": node,
                "file": node[2:],
                "label": _basename(node[2:]),
                "lines": sorted({e["_line"] for e in mine})[:10],
                "others": sorted(others)[:20],
                "issues": issues(node, "middle"),
            }
        )
    sink_ids = sorted({e["sink"] for e in shown}, key=lambda s: SINK_ORDER[s[2:]])
    sinks = [
        {"id": n, "group": n[2:], "label": sink_label(n[2:]), "issues": issues(n, "sink")}
        for n in sink_ids
    ]
    return {
        "total": len(edges),
        "shown": len(shown),
        "entries_total": len({e["entry"] for e in edges}),
        "middles_total": len({e["middle"] for e in edges}),
        "entries": entries,
        "middles": middles,
        "sinks": sinks,
        "edges": [{k: v for k, v in e.items() if not k.startswith("_")} for e in shown],
    }


def open_rows(db: Session, app_id: int, *, code_only: bool) -> list[IssueRow]:
    q = select(
        Finding.id, Finding.severity, Finding.title, Finding.evidence, Finding.check_id
    ).where(Finding.app_id == app_id, Finding.status == "open")
    if code_only:
        q = q.where(Finding.category == "code")
    return [
        IssueRow(fid, sev, title, ev if isinstance(ev, dict) else {})
        for fid, sev, title, ev, check_id in db.execute(q)
        if is_issue(check_id, sev)
    ]


def code_facts(db: Session, app: App) -> dict[str, Any]:
    newest = latest_result(db, app.id, CODE_SCAN)
    return {
        "has_code": bool(code_source(db, app)),
        "scanned_at": newest.at if newest else None,
    }


def app_paths(db: Session, app: App, cap: int = EDGE_CAP) -> dict[str, Any]:
    rows = open_rows(db, app.id, code_only=True)
    return {**code_facts(db, app), **paths_graph(rows, max(1, min(cap, EDGE_MAX)))}


def in_frame(
    points: list[dict[str, Any]], since: date | None, until: date | None
) -> list[dict[str, Any]]:
    """The points from the start of `since` to the end of `until` (UTC days, both included)."""
    start = datetime.combine(since, time.min, tzinfo=UTC) if since else None
    end = datetime.combine(until, time.min, tzinfo=UTC) + timedelta(days=1) if until else None
    return [
        p for p in points if (start is None or p["at"] >= start) and (end is None or p["at"] < end)
    ]


def open_issue_points(
    db: Session, app: App, since: date | None, until: date | None
) -> dict[str, Any]:
    """The open issues by severity each finished report kept, between two days, the newest
    REPORTS_MAX. first_at and last_at are the first and last report with counts at all, so
    "All time" can show its dates."""
    q = (
        select(Scan.id, Scan.finished_at, Scan.summary)
        .where(Scan.app_id == app.id, Scan.status == "done", Scan.kind != "recheck")
        .where(Scan.finished_at.is_not(None))
        .order_by(Scan.finished_at, Scan.id)
    )
    every: list[dict[str, Any]] = []
    for scan_id, at, summary in db.execute(q):
        counts = (summary or {}).get("open_counts")
        if isinstance(counts, dict) and at is not None:
            row = {s: int(counts.get(s) or 0) for s in SEVERITY_RANK}
            every.append({"scan_id": scan_id, "at": at, **row})
    inside = in_frame(every, since, until)
    return {
        "first_at": every[0]["at"] if every else None,
        "last_at": every[-1]["at"] if every else None,
        "total": len(inside),
        "points": inside[-REPORTS_MAX:],
    }
