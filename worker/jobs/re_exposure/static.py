"""re_static: reads the JavaScript the page visit saved and reports what it gives a reverse
engineer: public source maps, readable code, comments, internal hosts, private-looking routes,
a live development build, signing done in the browser and WebMCP tools. Obfuscated files are
listed as unreadable instead of passing as clean. The page visit's DOM summaries become findings
here too (.dom). Each readable file is also parsed (.parse) for
the API calls and routes it reveals, which are kept for the RE page and MCP. Per-script findings
are merged into one per check per app (.merge), so chunked builds don't repeat them.

Only declared (and same-named) source maps are fetched, through the SSRF guard (rule 14).
The readers of one script's text are in .script_text; this file turns what they find into
findings and runs the job.
Uses: core.targets, app.services.check_results, worker.jobs.js_cache, .security.retire,
.script_text, .framework, .fixes, .parse, .dom, .merge.
worker.jobs.visit_block (a visit the site's firewall blocked ends as couldn't check).
Used by: worker.jobs (handler map); queued by page_visit.
"""

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from app.services.check_results import block_of, latest_result
from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.entities import is_third_party
from worker.jobs.js_cache import js_cache_dir
from worker.jobs.re_exposure import framework, merge, parse, route_probe, suspicious
from worker.jobs.re_exposure.fixes import finish
from worker.jobs.re_exposure.script_text import (
    dev_notes,
    inline_map,
    internal_hosts,
    is_dev_build,
    is_obfuscated,
    is_readable,
    map_reference,
    parse_map,
    private_routes,
    readability,
    signing_hits,
    webmcp_tools,
)
from worker.jobs.save import save
from worker.jobs.security.retire import detect as detect_library
from worker.jobs.visit_block import save_blocked

SOURCE = "re_static"
MAX_MAPS = 10
MAX_MAP_TRIES = 20  # scripts whose map we look for, so a big app stays a few requests
MAX_MAP_BYTES = 20_000_000
MAX_REVEALED = 300  # API calls and routes kept per scan
_WRITE_VERB = re.compile(
    r"(?:^|[_.-])(create|add|update|edit|delete|remove|send|pay|buy|order|post|write|set|"
    r"transfer|cancel|refund)",
    re.IGNORECASE,
)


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
        evidence={"file": url, **ev},
    )


def map_finding(script_url: str, map_url: str, info: dict[str, Any]) -> FindingIn:
    full = info["has_content"]
    return _f(
        "re.source_map_public",
        Severity.critical if full else Severity.medium,
        "Your original source code is public (source map)"
        if full
        else "A source map with your file and function names is public",
        script_url,
        (
            f"{map_url} rebuilds {info['own_sources']} of your original files, with comments "
            "and real names. Anyone can read your code as you wrote it."
            if full
            else f"{map_url} maps the minified code back to your original file and function "
            "names, which makes it much easier to read."
        ),
        {"map": map_url, **info},
    )


def analyse_script(
    url: str, text: str, app_host: str, revealed: dict[str, list[Any]] | None = None
) -> list[FindingIn]:
    """Everything re_static reports about one first-party script, except source maps."""
    out: list[FindingIn] = []
    if is_readable(text, inline="#inline-" in url):
        # Info: readable code is a hardening point, not a hole (a hand-written static site's
        # script is meant to be read); what it may reveal is reported by its own checks.
        out.append(
            _f(
                "re.bundle_readable",
                Severity.info,
                "Production JavaScript isn't minified",
                url,
                "The code ships with its original names and layout, so reading it takes "
                "minutes instead of days.",
                {"bytes": len(text), **readability(text)},
            )
        )
    notes = dev_notes(text)
    if notes["comments"] or notes["console"]:
        out.append(
            _f(
                "re.comments_left",
                Severity.info,
                "Developer comments or console logging left in production JS",
                url,
                "Comments and log lines tell a reader what the code does and what isn't finished.",
                notes,
            )
        )
    hosts = internal_hosts(text, app_host)
    if hosts:
        out.append(
            _f(
                "re.internal_urls",
                Severity.medium,
                f"Internal or staging addresses in JS: {', '.join(hosts[:3])}",
                url,
                "These point attackers at servers that are usually less protected than production.",
                {"hosts": hosts},
            )
        )
    routes = private_routes(text, revealed)
    if routes:
        out.append(
            _f(
                "re.hidden_routes",
                Severity.medium,
                f"Private-looking routes named in JS: {', '.join(routes[:3])}",
                url,
                "The bundle lists pages that aren't meant for visitors. Attackers try these first.",
                {"routes": routes},
            )
        )
    if is_dev_build(text):
        out.append(
            _f(
                "re.dev_build",
                Severity.medium,
                "A development build is live",
                url,
                "Development builds ship readable code, extra error detail and debugging hooks.",
                {},
            )
        )
    sig = signing_hits(text)
    if sig:
        out.append(
            _f(
                "re.client_side_signing",
                Severity.info,
                "Request signing or a secret-looking value in browser code",
                url,
                "If requests are signed or prices are worked out in the browser, anyone can "
                "copy the logic and the secret. Heuristic: check it by hand.",
                {"matches": sig},
            )
        )
    has_tools, names = webmcp_tools(text)
    if has_tools:
        writes = [n for n in names if _WRITE_VERB.search(n)]
        out.append(
            _f(
                "re.webmcp_declared",
                Severity.medium if writes else Severity.info,
                "The page declares tools for AI agents (WebMCP)"
                + (f" that change data: {', '.join(writes[:3])}" if writes else ""),
                url,
                "Any AI agent visiting the page sees these tools and their inputs, and can call "
                "them like a user would.",
                {"tools": names, "writes": writes},
            )
        )
    return out


def find_map(client: httpx.Client, script_url: str, text: str) -> tuple[str, dict[str, Any]] | None:
    """The script's public source map: the declared one, or else <script>.map. None if none."""
    ref = map_reference(text)
    candidates: list[tuple[str, bytes | None]] = []
    if ref:
        raw = inline_map(ref)
        candidates.append(
            ("inline source map" if raw is not None else urljoin(script_url, ref), raw)
        )
    if not script_url.split("#")[0].endswith(".map") and "#inline-" not in script_url:
        guess = script_url.split("#")[0].split("?")[0] + ".map"
        if not candidates or candidates[0][0] != guess:
            candidates.append((guess, None))
    for map_url, raw in candidates:
        if raw is None:
            try:
                r = client.get(map_url)
            except (httpx.HTTPError, TargetBlocked):
                continue
            if r.status_code != 200 or len(r.content) > MAX_MAP_BYTES:
                continue
            raw = r.content
        info = parse_map(raw)
        if info:
            return map_url, info
    return None


def _first_party(url: str, app_host: str) -> bool:
    if "#inline-" in url:
        return True
    return not is_third_party(urlsplit(url).hostname or "", app_host)


def _unique(items: list[dict[str, str]], keys: tuple[str, ...]) -> list[dict[str, str]]:
    """First sighting of each item (by keys), capped."""
    out: dict[tuple[str, ...], dict[str, str]] = {}
    for it in items:
        out.setdefault(tuple(it[k] for k in keys), it)
    return list(out.values())[:MAX_REVEALED]


CONFIRM_KEYS = ("status", "confirmed")


def run_re_static(ctx: JobContext) -> None:
    visit = latest_result(ctx.db, ctx.app.id, "page_visit")
    if visit is None:
        raise JobSkipped("no page visit to read JS files from")
    if (block := block_of(visit)) is not None:
        save_blocked(ctx, SOURCE, block)  # the visit saw the firewall's page: nothing to read
        return
    app = ctx.app
    app_url, app_host = site_of(app)
    cache = js_cache_dir()
    scripts: list[tuple[str, str]] = []
    seen: set[str] = set()
    for f in visit.data.get("js_files", []):
        path = cache / f"{f['sha256']}.js"
        if f["sha256"] in seen or not path.exists() or not _first_party(f["url"], app_host):
            continue
        seen.add(f["sha256"])
        text = path.read_text(encoding="utf-8", errors="replace")
        if detect_library(f["url"], text):
            continue  # a known library (jQuery, React...), not the app's own code
        scripts.append((f["url"], text))
    fw = framework.detect(scripts)
    findings: list[FindingIn] = []
    maps: list[dict[str, Any]] = []
    unreadable: list[str] = []
    endpoints: list[dict[str, str]] = []
    routes: list[dict[str, str]] = []
    tries = 0
    with guarded_client(app.allowed_ports, timeout=15, scoped_header=header_for(app)) as client:
        for url, text in scripts:
            if is_obfuscated(text):
                unreadable.append(url)  # still look for its map: obfuscators keep the comment
            else:
                revealed = parse.extract(text)
                findings += analyse_script(url, text, app_host, revealed)
                endpoints += [{**e, "file": url} for e in revealed["endpoints"]]
                routes += [{"path": r, "file": url} for r in revealed["routes"]]
            if len(maps) < MAX_MAPS and tries < MAX_MAP_TRIES and "#inline-" not in url:
                tries += 1
                hit = find_map(client, url, text)
                if hit:
                    map_url, info = hit
                    maps.append({"script": url, "map": map_url, **info})
                    findings.append(map_finding(url, map_url, info))
    # One finding per check for the whole bundle, at the app's URL: chunk names change per deploy.
    findings = merge.per_app(findings, app_url)
    if any(f.check_id == "re.hidden_routes" for f in findings):
        # Routes that redirect to a login or answer 401/403 are guarded: lower those to info.
        with guarded_client(
            app.allowed_ports, timeout=10, scoped_header=header_for(app)
        ) as probe_client:
            findings = [route_probe.lower_if_guarded(probe_client, app_url, f) for f in findings]
    from worker.jobs.re_exposure import dom_findings as dom  # dom uses this module's helpers

    public: dict[str, dict[str, Any]] = {}
    checked: dict[str, dict[str, Any]] = {}  # one GET per suspicious URL per scan
    with guarded_client(app.allowed_ports, timeout=10, scoped_header=header_for(app)) as client:
        for page in visit.data.get("pages", []):
            links = (page.get("dom") or {}).get("links", [])
            for h in links:
                if h["url"] in checked:
                    h.update({k: v for k, v in checked[h["url"]].items() if k in CONFIRM_KEYS})
                elif h["confirm"] and len(checked) < suspicious.MAX_CONFIRM:
                    checked[h["url"]] = suspicious.confirm(client, [h])[0]
            findings += suspicious.findings(page["url"], links)
    for page in visit.data.get("pages", []):
        findings += dom.findings(page["url"], page.get("dom"))
        for k in (page.get("dom") or {}).get("public_keys", []):
            public.setdefault(k["masked"] + k["label"], {**k, "page": page["url"]})
    if public:
        first = next(iter(public.values()))["page"]
        findings.append(dom.public_keys_finding(first, list(public.values())[:20]))
    findings = [finish(f, fw) for f in findings]
    save(
        ctx,
        SOURCE,
        findings,
        {
            "framework": fw,
            "files_scanned": len(scripts),
            "maps": maps,
            "unreadable": unreadable,
            "endpoints": _unique(endpoints, ("method", "url")),
            "routes": _unique(routes, ("path",)),
        },
        # Not seeing a finding in a file we couldn't read proves nothing: keep it open.
        unchecked_pages=unreadable,
        # The same for a merged per-app finding (older per-file ones close as usual).
        keep_open=(lambda f: f.check_id in merge.PER_FILE_CHECKS and f.location == app_url)
        if unreadable
        else None,
    )
