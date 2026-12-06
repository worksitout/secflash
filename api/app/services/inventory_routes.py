"""The Routes tab of Inventory: every route the code declares (OWASP Noir, read by the code scan)
against what the scans reached and the repo's OpenAPI file. Reached means a scan of the live site
asked for that path: a page the visit opened or a call its JavaScript made, a page the logged-in
visit read, a page the headers check fetched, or an open issue a scan found at that address. A
GET-only visit doesn't count for a route that changes data. A route not reached gets the first
reason that fits, from what the scans stored: it answered 404, the code guards it with a login,
it changes data, it is on the logged-in visit's skip list, or nothing links to it. Nothing here
reaches out; the page reads what the newest results stored.
Uses: app.models, app.services.check_results, worker.jobs.access.rules (the skip list).
Used by: app.routes.inventory, app.services.inventory_lists (the tab's count), tests.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, AppTestAccount, CheckResult, Finding
from app.services.check_results import latest_good, latest_result
from worker.jobs.access.rules import denied

LIVE_SOURCES = ("page_visit", "access_check", "headers")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
NOT_REACHED, REACHED, ANSWERED_404, NOT_SCANNED = "not_reached", "reached", "answered_404", ""
LISTED, MISSING, ONLY = "listed", "missing", "only"
MAX_PARTS = 20
MAX_NAMED = 3  # paths named in a reason's line

# Each reason: (key, headline for the box, the table's line under "Not reached").
REASONS = {
    ANSWERED_404: ("Answered 404 at the live address", "Answered 404"),
    "role": ("Need a login with a role", "Needs a role"),
    "login": ("Need a login", "Needs a login"),
    "changes": ("Change data, so the look-only scan skipped them", "Changes data"),
    "skip_list": ("On the logged-in visit's skip list", "On the skip list"),
    "not_linked": ("Not linked from anywhere the scan looks", "Not linked from anywhere"),
}


def key(path: str) -> str:
    """One spelling for a path's run-time parts: :id, {id}, <int:id>, [id] and * become {}."""
    out = re.sub(r"\{[^}/]*\}|<[^>/]*>|\[\[?\.{0,3}[^\]/]*\]\]?|:[A-Za-z_]\w*\??|\*\w*", "{}", path)
    return out.rstrip("/") or "/"


def pattern(path: str) -> re.Pattern[str]:
    """A regex that an address's path matches when it is this route."""
    parts = [re.escape(p) for p in key(path).split("{}")]
    return re.compile("^" + "[^/]+".join(parts) + "/?$")


def part_of(path: str) -> str:
    """The part of the app a route belongs to: its first segment, two when the first is a
    version or "api" (/v1/orders)."""
    segs = [s for s in key(path).split("/") if s]
    if not segs or segs[0] == "{}":
        return "/"
    if re.fullmatch(r"v\d+|api", segs[0]) and len(segs) > 1 and segs[1] != "{}":
        return f"/{segs[0]}/{segs[1]}"
    return f"/{segs[0]}"


@dataclass
class Reach:
    """What the live scans asked for: paths by how they were asked."""

    any_method: set[str] = field(default_factory=set)  # the site's own calls, issues found there
    get_only: set[str] = field(default_factory=set)  # pages opened by GET-only visits
    not_found: set[str] = field(default_factory=set)  # paths that answered 404
    scanned: bool = False
    at: str = ""  # when the newest live result was saved


def _path(url: object, host: str | None) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.hostname and host and parts.hostname != host:
        return None
    return parts.path or "/"


def reach(db: Session, app: App) -> Reach:
    out = Reach()
    newest: list[CheckResult] = []
    for source in LIVE_SOURCES:
        row = latest_good(db, app.id, source) if source == "page_visit" else None
        row = row or latest_result(db, app.id, source)
        if row is None:
            continue
        newest.append(row)
        data = row.data or {}
        for page in data.get("pages") or []:
            if not isinstance(page, dict):
                continue
            path = _path(page.get("url"), app.host)
            if path:
                (out.not_found if page.get("status") == 404 else out.get_only).add(path)
            for call in page.get("api_calls") or []:
                if (called := _path(call, app.host)) is not None:
                    out.any_method.add(called)
        for answer in data.get("answers") or []:
            path = _path(answer.get("url"), app.host) if isinstance(answer, dict) else None
            if path:
                (out.not_found if answer.get("status") == 404 else out.get_only).add(path)
    locations = db.scalars(
        select(Finding.location).where(
            Finding.app_id == app.id, Finding.status == "open", Finding.location.like("http%")
        )
    )
    for location in locations:
        if (path := _path(location.split("#", 1)[0], app.host)) is not None:
            out.any_method.add(path)
    zap = db.scalar(
        select(CheckResult)
        .where(CheckResult.app_id == app.id, CheckResult.source.in_(("zap_baseline", "zap_full")))
        .order_by(CheckResult.id.desc())
        .limit(1)
    )
    newest += [zap] if zap is not None else []
    out.scanned = bool(newest)
    out.at = max(r.at for r in newest).isoformat() if newest else ""
    out.get_only -= out.not_found
    return out


def _state(route: dict[str, Any], seen: Reach, rx: re.Pattern[str]) -> str:
    if not seen.scanned:
        return NOT_SCANNED
    pools = [seen.any_method] if route["method"] in WRITES else [seen.any_method, seen.get_only]
    if any(rx.match(p) for pool in pools for p in pool):
        return REACHED
    if any(rx.match(p) for p in seen.not_found):
        return ANSWERED_404
    return NOT_REACHED


def _reason(route: dict[str, Any]) -> str:
    access = str(route.get("access") or "")
    if access.startswith("role:"):
        return "role"
    if access == "login":
        return "login"
    if route["method"] in WRITES:
        return "changes"
    if denied(route["path"]):
        return "skip_list"
    return "not_linked"


def _params(route: dict[str, Any]) -> list[dict[str, str]]:
    """Grouped by where they go, in the order path, query, body, header, cookie."""
    order = ("path", "query", "body", "header", "cookie")
    by: dict[str, list[str]] = {}
    for p in route.get("params") or []:
        if isinstance(p, dict) and p.get("in") in order:
            by.setdefault(str(p["in"]), []).append(str(p.get("name") or ""))
    return [{"where": w, "names": ", ".join(by[w])} for w in order if w in by]


def _named(paths: Iterable[str]) -> str:
    unique = list(dict.fromkeys(paths))
    shown = ", ".join(unique[:MAX_NAMED])
    return shown + (f" and {len(unique) - MAX_NAMED} more" if len(unique) > MAX_NAMED else "")


def _why_line(reason: str, rows: list[dict[str, Any]], spec: str, has_login: bool) -> str:
    paths = _named(r["path"] for r in rows)
    if reason == ANSWERED_404:
        return f"{paths}. In the code, but not deployed yet, or behind a feature switch."
    if reason in ("login", "role"):
        roles = sorted({r["needs"] for r in rows if r.get("needs")})
        said = f" The code asks for: {', '.join(roles)}." if roles else ""
        tail = " The scan has no test login for this app." if not has_login else ""
        return f"{paths}.{said}{tail}"
    if reason == "changes":
        methods = sorted({r["method"] for r in rows}, key=WRITES.index)
        joined = " and ".join(
            [", ".join(methods[:-1]), methods[-1]] if len(methods) > 1 else methods
        )
        return f"{joined} routes. An attack test with ZAP would send them."
    if reason == "skip_list":
        return f"{paths}. The logged-in visit never opens logout, delete, cancel or payment pages."
    in_spec = any(r["openapi"] == LISTED for r in rows)
    if spec and not in_spec:
        return f"{paths}. Not in {spec} and not called by the site's JavaScript."
    return f"{paths}. No page the scan opened links to them."


def coverage(route_map: dict[str, Any], seen: Reach, *, has_login: bool = True) -> dict[str, Any]:
    """The tab's numbers, parts, reasons and rows, from the code scan's route map."""
    routes = [r for r in route_map.get("routes") or [] if isinstance(r, dict)]
    spec = route_map.get("openapi") or None
    spec_name = str(spec["files"][0]).rsplit("/", 1)[-1] if spec and spec.get("files") else ""
    spec_ops = {(o["method"], key(o["path"])): o for o in (spec or {}).get("operations") or []}
    rows: list[dict[str, Any]] = []
    matched: set[tuple[str, str]] = set()
    for route in routes:
        k = (route["method"], key(route["path"]))
        state = _state(route, seen, pattern(route["path"]))
        reason = ANSWERED_404 if state == ANSWERED_404 else _reason(route)
        access = str(route.get("access") or "")
        if k in spec_ops:
            matched.add(k)
        rows.append(
            {
                "method": route["method"],
                "path": route["path"],
                "params": _params(route),
                "file": route.get("file") or "",
                "line": route.get("line") or 0,
                "state": state,
                "reason": REASONS[reason][1] if state in (NOT_REACHED, ANSWERED_404) else "",
                "reason_key": reason if state in (NOT_REACHED, ANSWERED_404) else "",
                "needs": access.removeprefix("role:") if access.startswith("role:") else "",
                "openapi": (LISTED if k in spec_ops else MISSING) if spec else "",
                "in_code": True,
            }
        )
    for k, op in spec_ops.items():
        if k in matched:
            continue
        state = _state(op, seen, pattern(op["path"]))
        rows.append(
            {
                "method": op["method"],
                "path": op["path"],
                "params": [],
                "file": "",
                "line": 0,
                "state": state,
                "reason": "",
                "reason_key": "",
                "needs": "",
                "openapi": ONLY,
                "in_code": False,
            }
        )
    code_rows = [r for r in rows if r["in_code"]]
    parts: dict[str, list[int]] = {}
    for r in code_rows:
        counts = parts.setdefault(part_of(r["path"]), [0, 0])
        counts[1] += 1
        counts[0] += r["state"] == REACHED
    why: dict[str, list[dict[str, Any]]] = {}
    for r in code_rows:
        if r["reason_key"]:
            why.setdefault(r["reason_key"], []).append(r)
    reasons = [
        {
            "key": k,
            "count": len(why[k]),
            "title": REASONS[k][0],
            "line": _why_line(k, why[k], spec_name, has_login),
        }
        for k in REASONS
        if k in why
    ]
    return {
        "routes": len(code_rows),
        "reached": sum(r["state"] == REACHED for r in code_rows),
        "not_reached": sum(r["state"] in (NOT_REACHED, ANSWERED_404) for r in code_rows),
        "params": sum(len(r.get("params") or []) for r in routes),
        "openapi": spec_name,
        "openapi_files": list((spec or {}).get("files") or []),
        "not_in_openapi": sum(r["openapi"] == MISSING for r in rows),
        "only_in_openapi": sum(r["openapi"] == ONLY for r in rows),
        "parts": [{"part": p, "reached": c[0], "total": c[1]} for p, c in sorted(parts.items())][
            :MAX_PARTS
        ],
        "parts_left_out": max(0, len(parts) - MAX_PARTS),
        "reasons": reasons,
        "rows": rows,
        "capped": bool(route_map.get("capped")),
        "scanned": seen.scanned,
        "scanned_at": seen.at,
        "needs_login": bool(why.get("login") or why.get("role")) and not has_login,
    }


def _has_login(db: Session, app: App) -> bool:
    account = db.scalar(select(AppTestAccount.id).where(AppTestAccount.app_id == app.id).limit(1))
    return account is not None or bool(app.test_login_user)


def build(db: Session, app: App) -> dict[str, Any]:
    """The Routes tab, or an empty one (routes 0) when no code scan read routes with Noir."""
    row = latest_result(db, app.id, "code_scan")
    data = (row.data or {}) if row is not None else {}
    route_map = data.get("route_map") if isinstance(data.get("route_map"), dict) else None
    base = {
        "repo": data.get("repo") or "",
        "commit": str(data.get("commit") or "")[:7],
        "code_at": row.at.isoformat() if row is not None else "",
    }
    if route_map is None:
        return {**base, **coverage({}, Reach()), "read": False}
    return {
        **base,
        **coverage(route_map, reach(db, app), has_login=_has_login(db, app)),
        "read": True,
    }


def count(code_scan: dict[str, Any] | None) -> int:
    """The tab's count without the reach: code routes plus routes only the OpenAPI file lists."""
    route_map = (code_scan or {}).get("route_map")
    if not isinstance(route_map, dict):
        return 0
    routes = {(r["method"], key(r["path"])) for r in route_map.get("routes") or []}
    spec = route_map.get("openapi") or {}
    only = {(o["method"], key(o["path"])) for o in spec.get("operations") or []} - routes
    return len(routes) + len(only)
