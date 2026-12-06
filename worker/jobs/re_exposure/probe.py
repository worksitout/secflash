"""re_probe: a few plain requests that show what a reverse engineer gets from the running app:
GraphQL introspection, public API docs, debug pages, error pages with stack traces, API
responses that send more than the page needs, no rate limit, and backend services the frontend
names (a Supabase project's tables and storage buckets, public object stores).

Every request goes through the SSRF guard (rule 14). All GET except one read-only GraphQL query.
Response values are never stored, only field names and counts (rule 18).
Uses: core.targets, app.services.check_results, .fixes, .framework, .vendors,
worker.jobs.visit_block (the site's firewall answering the home page ends as couldn't check).
Used by: worker.jobs (handler map).
"""

import json
import re
import secrets
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.services.check_results import latest_good
from core.findings import Category, FindingIn, Severity
from core.scope import in_scope, parse_patterns
from core.targets import TargetBlocked, check_url_resolved, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.js_cache import js_cache_dir
from worker.jobs.re_exposure import vendors
from worker.jobs.re_exposure.fixes import finish
from worker.jobs.save import save
from worker.jobs.visit_block import first_block, save_blocked

SOURCE = "re_probe"
MAX_BODY = 2_000_000
MAX_ENDPOINTS = 8
BURST = 20

GRAPHQL_PATHS = ("/graphql", "/api/graphql")
INTROSPECTION = "query{__schema{types{name}mutationType{fields{name}}}}"

# path, signature that proves it's the real thing (not a soft 404)
OPENAPI_PATHS: list[tuple[str, str]] = [
    ("/openapi.json", r'"(?:openapi|swagger)"\s*:'),
    ("/swagger.json", r'"(?:openapi|swagger)"\s*:'),
    ("/v3/api-docs", r'"(?:openapi|swagger)"\s*:'),
    ("/api-docs", r'"(?:openapi|swagger)"\s*:|swagger-ui'),
    ("/swagger-ui/", r"swagger-ui"),
    ("/docs", r"swagger-ui|SwaggerUIBundle"),
    ("/redoc", r"<redoc|redoc\.standalone"),
]
# path, signature, severity. Paths the exposed check already asks for are left out.
DEBUG_PATHS: list[tuple[str, str, Severity]] = [
    ("/actuator", r'"_links"\s*:', Severity.medium),
    ("/actuator/env", r'"propertySources"|"activeProfiles"', Severity.critical),
    ("/debug/vars", r'"memstats"|"cmdline"', Severity.critical),
    ("/debug/pprof/", r"Types of profiles available|/debug/pprof/goroutine", Severity.medium),
    ("/@vite/client", r"createHotContext|vite", Severity.medium),
    ("/elmah.axd", r"Error Log for", Severity.critical),
    ("/trace.axd", r"Application Trace", Severity.medium),
    ("/rails/info/properties", r"Rails version", Severity.medium),
    ("/_profiler/", r"Symfony Profiler", Severity.medium),
    ("/telescope", r"Laravel Telescope|window\.Telescope", Severity.medium),
    ("/__debug__/", r"djdt|Django Debug Toolbar", Severity.medium),
]
STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|"
    r"\bat [\w.$<>]+ \((?:/|[A-Z]:\\|file:)[^)]+:\d+:\d+\)|"
    r"\bat (?:/|[A-Z]:\\)[\w/\\.-]+\.(?:js|ts|mjs):\d+:\d+|"
    r"Exception in thread|Whoops! There was an error|Django Version:|SQLSTATE\[|"
    r"<b>(?:Fatal error|Warning|Notice)</b>:|Stack trace:|java\.lang\.\w+Exception|"
    r"System\.\w+Exception|ActionController::RoutingError"
)
SENSITIVE_HIGH = {
    "password",
    "passwd",
    "password_hash",
    "hash",
    "salt",
    "token",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "private_key",
}
SENSITIVE = {
    "email",
    "role",
    "roles",
    "is_admin",
    "isadmin",
    "admin",
    "permissions",
    "ip",
    "ip_address",
    "last_ip",
    "internal_id",
    "phone",
    "ssn",
    "dob",
    "birthdate",
    "address",
    "stripe_customer_id",
    "customer_id",
}
RATE_HEADERS = (
    "ratelimit-limit",
    "x-ratelimit-limit",
    "ratelimit-policy",
    "retry-after",
    "x-rate-limit-limit",
)


def _norm(key: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", key).lower()


def field_names(data: Any, depth: int = 0, out: set[str] | None = None) -> set[str]:
    """Every key in a JSON value (up to 4 levels deep). Values are never kept."""
    out = set() if out is None else out
    if depth > 4 or len(out) > 500:
        return out
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(k, str):
                out.add(_norm(k))
            field_names(v, depth + 1, out)
    elif isinstance(data, list):
        for v in data[:20]:
            field_names(v, depth + 1, out)
    return out


def sensitive_fields(names: set[str]) -> tuple[list[str], list[str]]:
    high = sorted(n for n in names if n in SENSITIVE_HIGH)
    mid = sorted(n for n in names if n in SENSITIVE)
    return high, mid


def _f(
    check_id: str, sev: Severity, title: str, url: str, summary: str, ev: dict[str, Any]
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.re,
        severity=sev,
        title=title,
        location=url,
        summary=summary,
        evidence=ev,
    )


def _body(r: httpx.Response) -> str:
    return r.content[:MAX_BODY].decode("utf-8", errors="replace")


def graphql_findings(client: httpx.Client, base: str) -> list[FindingIn]:
    for path in GRAPHQL_PATHS:
        url = base + path
        try:
            r = client.post(url, json={"query": INTROSPECTION})
            schema = r.json().get("data", {}).get("__schema") if r.status_code == 200 else None
        except (httpx.HTTPError, TargetBlocked, ValueError, AttributeError):
            continue
        if not isinstance(schema, dict):
            continue
        types = [t.get("name") for t in schema.get("types") or [] if isinstance(t, dict)]
        own = [t for t in types if isinstance(t, str) and not t.startswith("__")]
        mutations = [
            m.get("name")
            for m in ((schema.get("mutationType") or {}).get("fields") or [])
            if isinstance(m, dict)
        ]
        return [
            _f(
                "re.graphql_introspection",
                Severity.medium,
                "GraphQL describes its whole API to anyone (introspection is on)",
                url,
                f"Anyone can download the full schema: {len(own)} types and {len(mutations)} "
                "mutations, with every field. It's a map of your API.",
                {"types": len(own), "mutations": len(mutations), "examples": mutations[:5]},
            )
        ]
    return []


def openapi_findings(client: httpx.Client, base: str) -> list[FindingIn]:
    out: list[FindingIn] = []
    for path, sig in OPENAPI_PATHS:
        url = base + path
        try:
            r = client.get(url)
        except (httpx.HTTPError, TargetBlocked):
            continue
        body = _body(r)
        if r.status_code != 200 or not re.search(sig, body):
            continue
        ops = 0
        try:
            paths = json.loads(body).get("paths") or {}
            ops = sum(len(v) for v in paths.values() if isinstance(v, dict))
        except (ValueError, AttributeError):
            pass
        out.append(
            _f(
                "re.openapi_public",
                Severity.medium,
                f"Public API documentation at {path}",
                url,
                "Every endpoint, parameter and response shape is listed for anyone. Attackers "
                "use it to skip the guessing.",
                {"path": path, "operations": ops},
            )
        )
        break  # one is enough to say the API is documented publicly
    return out


def debug_findings(client: httpx.Client, base: str) -> list[FindingIn]:
    out: list[FindingIn] = []
    for path, sig, sev in DEBUG_PATHS:
        url = base + path
        try:
            r = client.get(url)
        except (httpx.HTTPError, TargetBlocked):
            continue
        if r.status_code == 200 and re.search(sig, _body(r)):
            out.append(
                _f(
                    "re.debug_endpoints",
                    sev,
                    f"Debug page open: {path}",
                    url,
                    "Debug pages show settings, internals and sometimes secrets to anyone who "
                    "finds them.",
                    {"path": path},
                )
            )
    return out


def error_findings(client: httpx.Client, base: str) -> list[FindingIn]:
    tag = secrets.token_hex(6)
    for url in (f"{base}/secflash-{tag}", f"{base}/?secflash[]={tag}&id[]=x&page=%ff"):
        try:
            r = client.get(url)
        except (httpx.HTTPError, TargetBlocked):
            continue
        m = STACK_TRACE.search(_body(r))
        if m:
            return [
                _f(
                    "re.verbose_errors",
                    Severity.medium,
                    "Error pages show a stack trace",
                    base + "/",
                    "Stack traces give away file paths, framework versions and how the code is "
                    "laid out.",
                    {"status": r.status_code, "matched": m.group(0)[:80]},
                )
            ]
    return []


def response_findings(client: httpx.Client, endpoints: list[str]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for url in endpoints[:MAX_ENDPOINTS]:
        try:
            r = client.get(url, headers={"Accept": "application/json"})
            data = r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, TargetBlocked, ValueError):
            continue
        if data is None:
            continue
        high, mid = sensitive_fields(field_names(data))
        if not (high or mid):
            continue
        out.append(
            _f(
                "re.overexposed_response",
                Severity.critical if high else Severity.medium,
                f"API response includes {', '.join((high + mid)[:4])}",
                url,
                "The browser gets fields it doesn't need. Anyone watching the network tab, or "
                "calling the API directly, gets them too.",
                {"fields": high + mid},
            )
        )
    return out


def rate_limit_findings(client: httpx.Client, url: str) -> list[FindingIn]:
    """BURST quick GETs. A finding when every one succeeds with no sign of a limit."""
    statuses: list[int] = []
    for _ in range(BURST):
        try:
            r = client.get(url)
        except (httpx.HTTPError, TargetBlocked):
            return []
        statuses.append(r.status_code)
        if r.status_code == 429 or any(h in r.headers for h in RATE_HEADERS):
            return []
    if any(s >= 400 for s in statuses):
        return []
    return [
        _f(
            "re.api_no_rate_limit",
            Severity.medium,
            "No rate limit: the API answered every request",
            url,
            f"{BURST} quick requests in a row all got an answer, with no limit and no "
            "rate-limit headers. A copied client or a scraper can call it as often as it likes.",
            {"requests": BURST, "statuses": sorted(set(statuses))},
        )
    ]


def _visit(ctx: JobContext) -> tuple[list[str], str]:
    """The same-origin API calls the last page visit that got through saw, and the build tool
    re_static found."""
    data: dict[str, Any] = {}
    for source in ("page_visit", "re_static"):
        row = latest_good(ctx.db, ctx.app.id, source)
        data[source] = row.data if row else {}
    calls: list[str] = []
    for page in data["page_visit"].get("pages", []):
        for u in page.get("api_calls", []):
            if u not in calls:
                calls.append(u)
    return calls, str(data["re_static"].get("framework") or "plain")


MAX_FRONTEND_FILES = 80
MAX_FRONTEND_BYTES = 4_000_000


def _frontend_texts(ctx: JobContext) -> list[str]:
    """The JavaScript the page visit saved (bundles, inline scripts and lazy chunks), read from
    the worker's JS cache. Where the Supabase URL, anon key and bucket names live."""
    row = latest_good(ctx.db, ctx.app.id, "page_visit")
    if row is None:
        return []
    cache = js_cache_dir()
    texts: list[str] = []
    total = 0
    for f in (row.data or {}).get("js_files", [])[:MAX_FRONTEND_FILES]:
        path = cache / f"{f['sha256']}.js"
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        texts.append(text)
        total += len(text)
        if total >= MAX_FRONTEND_BYTES:
            break
    return texts


def run_re_probe(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    base = app_url.rstrip("/")
    try:
        check_url_resolved(base + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    endpoints, fw = _visit(ctx)
    host = urlsplit(base).hostname
    # API calls the page visit saw: same host only, and never one the owner excluded (the
    # rate-limit probe sends a burst to the first). Include is about pages, so it isn't applied.
    excl = parse_patterns(app.scope_exclude)
    endpoints = [u for u in endpoints if urlsplit(u).hostname == host and in_scope(u, [], excl)]
    findings: list[FindingIn] = []
    with guarded_client(app.allowed_ports, timeout=15, scoped_header=header_for(app)) as client:
        block = first_block(client, base + "/")
        if block is not None:
            # Every probe would get the firewall's page: "nothing found" would be a guess.
            save_blocked(ctx, SOURCE, block)
            return
        findings += graphql_findings(client, base)
        findings += openapi_findings(client, base)
        findings += debug_findings(client, base)
        findings += error_findings(client, base)
        findings += response_findings(client, endpoints)
        if endpoints:  # a home page without a limit is normal; an API without one isn't
            findings += rate_limit_findings(client, endpoints[0])
    # Backend services the frontend names (Supabase tables and buckets, public object stores).
    # Each gets its own client pinned to that host (vendors.run), outside the app's client above.
    texts = _frontend_texts(ctx)
    findings += vendors.run(texts, host or "", list(app.allowed_ports or []))
    findings = [finish(f, fw) for f in findings]
    # A vendor check is only "checked" when the frontend named something for it; otherwise its
    # earlier finding stays open (the config may just have moved server-side).
    probed = vendors.probed_checks(texts)
    vendor_unchecked = [c for c in ("re.supabase_readable", "re.public_buckets") if c not in probed]
    save(
        ctx,
        SOURCE,
        findings,
        {"endpoints_checked": len(endpoints[:MAX_ENDPOINTS]), "framework": fw},
        # Without API calls from a page visit the endpoint checks had nothing to look at.
        unchecked_checks=([] if endpoints else ["re.overexposed_response", "re.api_no_rate_limit"])
        + vendor_unchecked,
    )
