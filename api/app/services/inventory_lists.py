"""The short lists of the Inventory page: Domains, API endpoints and Third parties, with the Tech
stack from app.services.inventory_stack, built from what the newest scans stored. Each row says how
we know (API endpoints from the live site and from the routes the code scan read in the repo,
the same path as one row), and a value no check read stays empty: a host seen in certificate
logs is never called
live, and access to an endpoint is only claimed where a logged-out visit really called it. The
lists read the newest result that saw the site: when the site's firewall blocked the newest
visit they keep the last good picture and visit_block says so.
Domains say when SecFlash first saw each name and mark the new ones (app.services.domain_names).
Uses: app.models, app.services (check_results, domain_names, inventory, inventory_ai,
inventory_routes, inventory_stack, surface_names, visit_state),
core.codes.
Used by: app.routes.inventory.
"""

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding
from app.services import (
    domain_names,
    inventory,
    inventory_ai,
    inventory_data_map,
    inventory_routes,
    inventory_stack,
    surface_names,
    visit_state,
)
from app.services.check_results import latest_good
from core.codes import resolve

RESULTS = (
    "attack_surface",
    "code_scan",
    "email_dns",
    "headers",
    "page_visit",
    "re_static",
    "tls",
    "waf_present",
)
FINDINGS = (
    "re.graphql_introspection",
    "re.hidden_routes",
    "re.openapi_public",
    "scripts.new_third_party",
    "surface.dangling_cname",
    "surface.nonprod",
    "surface.subdomains",
)
CERT_LOGS = "Certificate logs"
OWN_ADDRESS = "This app's address"
WHAT_FOR = {
    "ad": "Advertising",
    "analytics": "Analytics",
    "cdn": "CDN",
    "consent-provider": "Consent banner",
    "content": "Content",
    "customer-success": "Customer support",
    "hosting": "Hosting",
    "marketing": "Marketing",
    "other": "Other",
    "payments": "Payments",
    "social": "Social media",
    "support": "Customer support",
    "tag-manager": "Tag manager",
    "utility": "Utility",
    "video": "Video",
}
COUNTRIES: dict[str, str] = {
    "AT": "Austria",
    "AU": "Australia",
    "BE": "Belgium",
    "CA": "Canada",
    "CH": "Switzerland",
    "DE": "Germany",
    "DK": "Denmark",
    "ES": "Spain",
    "FI": "Finland",
    "FR": "France",
    "GB": "United Kingdom",
    "HR": "Croatia",
    "IE": "Ireland",
    "IT": "Italy",
    "JP": "Japan",
    "NL": "Netherlands",
    "NO": "Norway",
    "PL": "Poland",
    "SE": "Sweden",
    "SG": "Singapore",
    "US": "United States",
}


def _results(db: Session, app: App) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for source in RESULTS:
        row = latest_good(db, app.id, source)
        if row is not None and isinstance(row.data, dict):
            out[source] = row.data
    return out


def _open_findings(db: Session, app: App) -> dict[str, list[Finding]]:
    """Everything not fixed: an issue marked expected or ignored is still true of the host."""
    out: dict[str, list[Finding]] = {}
    for row in db.scalars(
        select(Finding).where(
            Finding.app_id == app.id, Finding.check_id.in_(FINDINGS), Finding.status != "fixed"
        )
    ):
        out.setdefault(row.check_id, []).append(row)
    return out


def _pages(results: dict[str, dict[str, Any]], source: str) -> list[dict[str, Any]]:
    found = results.get(source, {}).get("pages")
    return [p for p in (found if isinstance(found, list) else []) if isinstance(p, dict)]


# --- Domains ------------------------------------------------------------------------------------


def _certificate(results: dict[str, dict[str, Any]], now: datetime) -> str:
    cert = results.get("tls", {}).get("certificate")
    if not isinstance(cert, dict):
        return ""
    if cert.get("ok") is False:
        return "Failed"
    if not cert.get("not_after"):
        return ""
    days = (datetime.fromisoformat(str(cert["not_after"])) - now).days
    return f"{days} days left" if days >= 0 else "Expired"


def _points_at(name: surface_names.Name | None) -> str:
    if name is None:
        return ""
    return name.cname or (name.addresses[0] if name.addresses else "")


def _through(name: surface_names.Name | None) -> str:
    """The proxy, firewall or platform in front of a host, when a check read one."""
    shown = (surface_names.PROXY, surface_names.FIREWALL, surface_names.PLATFORM)
    return name.front.label if name is not None and name.front.kind in shown else ""


def _app_host_row(
    app: App,
    results: dict[str, dict[str, Any]],
    now: datetime,
    name: surface_names.Name | None,
) -> dict[str, Any] | None:
    certificate = _certificate(results, now)
    pages = _pages(results, "headers")
    if not pages and not certificate:
        return None
    state = "Not read"
    edge = ""
    if pages:
        state = "Live"
        target = urlsplit(str(pages[0].get("final_url") or "")).hostname
        if target and target != app.host:
            state = f"Redirects to {target}"
        headers = pages[0].get("headers")
        found = inventory_stack.edge_of(headers) if isinstance(headers, dict) else None
        edge = found[1] if found else ""
    return {
        "address": app.host,
        "state": state,
        "certificate": certificate,
        "points_at": _points_at(name),
        "through": _through(name) or edge,
        "how": OWN_ADDRESS,
        "code": "",
    }


def _live_hosts(findings: dict[str, list[Finding]]) -> set[str]:
    live: set[str] = set()
    for row in findings.get("surface.subdomains", []):
        for entry in (row.evidence or {}).get("live") or []:
            if isinstance(entry, dict) and entry.get("host"):
                live.add(str(entry["host"]))
    return live


def _state(
    host: str,
    probed: bool,
    live: set[str],
    test_hosts: set[str],
    name: surface_names.Name | None,
) -> str:
    if not probed:
        return "In certificate logs, not tested"
    if host in test_hosts:
        return "Live, looks like a test host"
    if name.live if name is not None and name.live is not None else host in live:
        return "Live"
    return "No longer in DNS" if name is not None and name.dns == "gone" else "No answer"


def domains(
    app: App,
    results: dict[str, dict[str, Any]],
    findings: dict[str, list[Finding]],
    now: datetime,
    sources: surface_names.Sources,
    seen: dict[str, domain_names.FirstSeen] | None = None,
) -> list[dict[str, Any]]:
    """The app's host first, then what certificate logs named. Only the app's own address has its
    certificate read. Where a host points and what is in front come from app.services.surface_names,
    the same rows the attack surface map draws. `seen`: when each name was first seen."""
    seen = seen or {}
    data = results.get("attack_surface", {})
    stored = surface_names.stored(data) or []
    names = {n.host: n for n in surface_names.read(stored, sources)}
    probed = bool(data.get("probed"))
    live = _live_hosts(findings)
    test_hosts = {f.location for f in findings.get("surface.nonprod", [])}
    dangling = {f.location: f for f in findings.get("surface.dangling_cname", [])}
    own = _app_host_row(app, results, now, names.get(app.host or ""))
    rows = [own] if own else []
    for host in sorted({str(h) for h in data.get("subdomains") or []}):
        problem = dangling.get(host)
        if host == app.host and own:
            continue
        rows.append(
            {
                "address": host,
                "state": "Points at a name that doesn't exist"
                if problem
                else _state(host, probed, live, test_hosts, names.get(host)),
                "certificate": "",
                "points_at": str((problem.evidence or {}).get("target") or "")
                if problem
                else _points_at(names.get(host)),
                "through": _through(names.get(host)),
                "how": CERT_LOGS,
                "code": resolve(problem.check_id).code if problem else "",
            }
        )
    for row in rows:
        found = seen.get(str(row["address"]))
        row["first_seen"] = found.at if found else None
        row["new"] = bool(found and found.new)
    return rows


# --- API endpoints ------------------------------------------------------------------------------


def _path(raw: str, host: str | None) -> str | None:
    """The path of a same-site address, query dropped (a query can hold a token), or None for
    another site's."""
    try:
        parts = urlsplit(raw)
        other = parts.hostname and parts.hostname != host
    except ValueError:  # text from a scanned script, not always an address
        return None
    if other:
        return None
    return parts.path or None


FROM_REPO = "From the repo"


def _found_in(in_code: bool, in_visit: bool, in_repo: bool = False) -> str:
    """Every source that named the path: "From the repo" alone, "JavaScript and the repo"."""
    if in_repo and not (in_code or in_visit):
        return FROM_REPO
    parts = ["JavaScript"] if in_code else []
    if in_visit:
        parts.append("the page visit" if parts else "Page visit")
    if in_repo:
        parts.append("the repo")
    return ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1]


def _same(path: str) -> str:
    """The key two sources share for one path: a run-time part's name differs between them
    ({id} in the repo, {x} in the bundle)."""
    return re.sub(r"\{[^}]*\}", "{}", path.rstrip("/") or "/")


def _repo_routes(results: dict[str, dict[str, Any]]) -> dict[str, dict[str, str]]:
    """The routes the newest code scan read from the repo, by shared key."""
    found = (results.get("code_scan", {}).get("routes") or {}).get("endpoints") or []
    return {
        _same(str(r["path"])): {"method": str(r.get("method") or "Any"), "path": str(r["path"])}
        for r in found
        if isinstance(r, dict) and r.get("path")
    }


def endpoints(
    app: App, results: dict[str, dict[str, Any]], findings: dict[str, list[Finding]]
) -> list[dict[str, str]]:
    bundle = results.get("re_static", {})
    named: dict[str, str] = {}
    for entry in bundle.get("endpoints") or []:
        path = _path(str(entry.get("url") or ""), app.host) if isinstance(entry, dict) else None
        if path:
            named.setdefault(path, str(entry.get("method") or "Any"))
    called = {
        path
        for page in _pages(results, "page_visit")
        for url in page.get("api_calls") or []
        if (path := _path(str(url), app.host))
    }
    private = {
        str(route)
        for row in findings.get("re.hidden_routes", [])
        for route in (row.evidence or {}).get("routes") or []
    }
    rows: dict[str, dict[str, str]] = {}
    for path in sorted(named.keys() | called):
        rows[path] = {
            "method": named.get(path, "Any"),
            "path": path,
            "access": "Called while logged out" if path in called else "Not tested",
            "found_in": _found_in(path in named, path in called),
        }
    for entry in bundle.get("routes") or []:
        path = str(entry.get("path") or "") if isinstance(entry, dict) else ""
        if path and path not in rows:
            rows[path] = {
                "method": "Route",
                "path": path,
                "access": "Not tested",
                "found_in": "JavaScript",
            }
    for path, row in rows.items():
        if path in private and row["access"] == "Not tested":
            row["access"] = "Private-looking, public in the code"
    for check, label in (
        ("re.openapi_public", "Public API file"),
        ("re.graphql_introspection", "GraphQL schema"),
    ):
        for finding in findings.get(check, []):
            path = _path(finding.location, app.host)
            if path:
                rows[path] = {
                    "method": "GET" if check == "re.openapi_public" else "POST",
                    "path": path,
                    "access": "Public",
                    "found_in": label,
                }
    return _with_repo(rows, _repo_routes(results))


def _with_repo(
    rows: dict[str, dict[str, str]], repo: dict[str, dict[str, str]]
) -> list[dict[str, str]]:
    """The live rows joined with the repo's routes: the same path is one row naming both
    sources (its method from the repo when the live site didn't say), the rest are added."""
    live = {_same(path): row for path, row in rows.items()}
    for key, route in repo.items():
        row = live.get(key)
        if row is None:
            live[key] = {**route, "access": "Not tested", "found_in": FROM_REPO}
            continue
        if row["found_in"] in ("JavaScript", "Page visit", "JavaScript and the page visit"):
            in_code, in_visit = "JavaScript" in row["found_in"], "isit" in row["found_in"]
            row["found_in"] = _found_in(in_code, in_visit, in_repo=True)
        else:
            row["found_in"] += " and the repo"
        if row["method"] in ("Any", "Route"):
            row["method"] = route["method"]
    return sorted(live.values(), key=lambda r: (r["access"] == "Not tested", r["path"]))


# --- Third parties ------------------------------------------------------------------------------


def _where(seen: int, total: int) -> str:
    if seen == total and total > 1:
        return "Every page"
    return f"{seen} of {total} page{'' if total == 1 else 's'}"


def _note(flow: dict[str, Any], cookies: set[str], fresh: set[str], hosts: set[str]) -> str:
    code = str(flow.get("country") or "")
    place = COUNTRIES.get(code, code)
    if place and flow.get("in_eu") is False:
        place += ", outside the EU"
    notes = [place] if place else []
    if flow.get("owner") and str(flow["owner"]) in cookies:
        notes.append("Sets cookies before consent")
    if hosts & fresh:
        notes.append("New script")
    return ". ".join(notes)


def _cookie_owners(pages: list[dict[str, Any]]) -> set[str]:
    return {
        str(cookie["owner"])
        for page in pages
        for cookie in page.get("cookies") or []
        if cookie.get("third_party") and cookie.get("owner")
    }


def _new_hosts(findings: dict[str, list[Finding]]) -> set[str]:
    """Hosts of open "new script source" issues: the location ends in #script-host=<host>."""
    return {
        f.location.rsplit("#script-host=", 1)[-1]
        for f in findings.get("scripts.new_third_party", [])
    }


def third_parties(
    results: dict[str, dict[str, Any]], findings: dict[str, list[Finding]]
) -> list[dict[str, str]]:
    pages = _pages(results, "page_visit")
    kinds = inventory_data_map.kinds_by_host(results.get("page_visit", {}).get("data_map"))
    cookies = _cookie_owners(pages)
    fresh = _new_hosts(findings)
    merged: dict[str, dict[str, Any]] = {}
    for index, page in enumerate(pages):
        for flow in page.get("data_flow") or []:
            host = str(flow.get("host") or "")
            name = str(flow.get("company") or flow.get("owner") or host)
            if not name:
                continue
            row = merged.setdefault(
                name, {"flow": flow, "pages": set(), "hosts": set(), "requests": 0}
            )
            row["pages"].add(index)
            row["hosts"].add(host)
            row["requests"] += int(flow.get("requests") or 0)
    out = []
    for name, row in merged.items():
        count = row["requests"]
        category = str(row["flow"].get("category") or "")
        out.append(
            {
                "service": name,
                "what": WHAT_FOR.get(category, category.capitalize() or "Not known"),
                "where": _where(len(row["pages"]), len(pages)),
                "note": _note(row["flow"], cookies, fresh, row["hosts"]),
                "how": f"Page visit: {count} request{'' if count == 1 else 's'}",
                "data": next((kinds[h] for h in sorted(row["hosts"]) if kinds.get(h)), ""),
            }
        )
    return sorted(out, key=lambda r: (r["what"] == "Not known", r["service"].lower()))


def _domain(results: dict[str, dict[str, Any]]) -> str:
    """The domain the attack surface check listed names for."""
    return str(results.get("attack_surface", {}).get("domain") or "")


def lists(db: Session, app: App, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    results = _results(db, app)
    findings = _open_findings(db, app)
    return {
        "dependencies": inventory.dependency_count(db, app),
        "stack": inventory_stack.build(inventory.stack_packages(db, app), results),
        "domains": domains(
            app,
            results,
            findings,
            now,
            surface_names.sources(db),
            domain_names.first_seen(db, _domain(results), now),
        ),
        "endpoints": endpoints(app, results, findings),
        "third_parties": third_parties(results, findings),
        "visit_block": visit_state.visit_block(db, app.id),
        "routes": inventory_routes.count(results.get("code_scan")),
        "ai": inventory_ai.count(results.get("code_scan")),
    }
