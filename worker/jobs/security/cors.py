"""CORS check: asks the app's home page and the same-site API calls the last page visit saw, with a
foreign Origin and with Origin: null, whether another site's JavaScript may read the answer. Flags
an echoed foreign origin with credentials (any site can read a logged-in visitor's data), `*` with
credentials, the `null` origin allowed, and (info) any origin echoed without credentials.

GET and OPTIONS only, at most 3 requests per address and MAX_URLS addresses, bodies never read.
Every request goes through the SSRF guard pinned to the app's host (rule 14); the app's custom
request header goes with them; excluded paths (scan scope) are skipped and keep their findings.
Uses: app.services.check_results, core.scope, core.targets, worker.jobs.app_header,
worker.jobs.save, worker.jobs.visit_block (a firewall's answer ends as couldn't check).
Used by: worker.jobs (kind "cors").
"""

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.services.check_results import latest_good
from core.findings import Category, FindingIn, Severity
from core.scope import in_scope, parse_patterns
from core.targets import TargetBlocked, check_url_resolved, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.save import save
from worker.jobs.visit_block import first_block, save_blocked

SOURCE = "cors"
# A reserved name (RFC 2606): no real site can ever be this origin.
FOREIGN = "https://secflash-cors-check.example"
MAX_URLS = 9  # the home page and up to 8 API calls
MAX_EVIDENCE = 10


@dataclass
class Seen:
    """What one address answered: the CORS headers per probe ("foreign", "null")."""

    url: str
    answers: dict[str, tuple[str, bool]] = field(default_factory=dict)  # probe -> (acao, creds)


# check_id -> severity, title, summary, fix
KINDS: dict[str, tuple[Severity, str, str, str]] = {
    "cors.reflect_credentials": (
        Severity.critical,
        "Any website can read logged-in answers (CORS echoes the origin with credentials)",
        "The app copies whatever Origin it is sent into Access-Control-Allow-Origin and also "
        "sends Access-Control-Allow-Credentials: true. A page on any other site can call it with "
        "the visitor's cookies and read the answer.",
        "Check the Origin against a fixed list of your own sites and only then echo it; never "
        "echo it unchecked when credentials are allowed.",
    ),
    "cors.null_origin": (
        Severity.medium,
        "CORS trusts the null origin",
        "The app answers Access-Control-Allow-Origin: null. Sandboxed iframes and local files "
        "send that origin, so any site can get it and read the answer.",
        "Remove null from the allowed origins.",
    ),
    "cors.wildcard_credentials": (
        Severity.medium,
        "CORS sends * together with credentials",
        "The app answers Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: "
        "true. Browsers refuse that pair, so it doesn't leak by itself, but it shows the API is "
        "meant to be read with cookies from anywhere: one change to echoing the origin and it "
        "does.",
        "Send your own site's origin instead of *, or drop Allow-Credentials if no cookies are "
        "needed.",
    ),
    "cors.reflect_any": (
        Severity.info,
        "CORS echoes any origin (without credentials)",
        "The app copies any Origin into Access-Control-Allow-Origin, without allowing "
        "credentials. Any site can read these answers, but only what a visitor without a login "
        "would get.",
        "Fine for public data. Otherwise allow only your own sites' origins.",
    ),
}


def _ask(client: httpx.Client, method: str, url: str, origin: str) -> tuple[str, bool] | None:
    """One request with this Origin; (Access-Control-Allow-Origin, credentials allowed), or None
    when the address didn't answer. The body is never read."""
    headers = {"Origin": origin}
    if method == "OPTIONS":
        headers["Access-Control-Request-Method"] = "GET"
    try:
        with client.stream(method, url, headers=headers) as r:
            acao = r.headers.get("access-control-allow-origin", "").strip()
            creds = r.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    except (httpx.HTTPError, TargetBlocked):
        return None
    return acao, creds


def probe(client: httpx.Client, url: str) -> Seen | None:
    """GET with a foreign origin (OPTIONS when the GET carries no CORS header), then GET with
    Origin: null. None when the address didn't answer at all."""
    seen = Seen(url)
    first = _ask(client, "GET", url, FOREIGN)
    if first is None:
        return None
    if not first[0]:
        first = _ask(client, "OPTIONS", url, FOREIGN) or first
    seen.answers["foreign"] = first
    null = _ask(client, "GET", url, "null")
    if null is not None:
        seen.answers["null"] = null
    return seen


def classify(seen: Seen) -> list[str]:
    """The check_ids one address earns."""
    out: list[str] = []
    acao, creds = seen.answers.get("foreign", ("", False))
    if acao == FOREIGN:
        out.append("cors.reflect_credentials" if creds else "cors.reflect_any")
    elif acao == "*" and creds:
        out.append("cors.wildcard_credentials")
    n_acao, _ = seen.answers.get("null", ("", False))
    if n_acao == "null":
        out.append("cors.null_origin")
    return out


def findings_for(base: str, seens: list[Seen]) -> list[FindingIn]:
    """One finding per kind for the app (location: the app), every address it was seen at in the
    evidence. A null origin allowed with credentials is critical."""
    hits: dict[str, list[Seen]] = {}
    for s in seens:
        for cid in classify(s):
            hits.setdefault(cid, []).append(s)
    out: list[FindingIn] = []
    for cid, where in hits.items():
        sev, title, summary, fix = KINDS[cid]
        if cid == "cors.null_origin" and any(s.answers["null"][1] for s in where):
            sev = Severity.critical
            summary += " Credentials are allowed too, so a visitor's logged-in data can be read."
        first = where[0]
        probe_name = "null" if cid == "cors.null_origin" else "foreign"
        acao, creds = first.answers[probe_name]
        out.append(
            FindingIn(
                check_id=cid,
                category=Category.security,
                severity=sev,
                title=title,
                location=base,
                summary=summary,
                evidence={
                    "sent_origin": "null" if probe_name == "null" else FOREIGN,
                    "allow_origin": acao,
                    "allow_credentials": creds,
                    "urls": [s.url for s in where][:MAX_EVIDENCE],
                    "count": len(where),
                },
                fix=fix,
            )
        )
    return out


def targets(ctx: JobContext, base: str) -> tuple[list[str], bool]:
    """The addresses to ask: the home page (when inside the scan scope) and the same-host API
    calls the newest page visit saw (excluded paths dropped). Also whether any API call was
    there to ask."""
    app = ctx.app
    host = urlsplit(base).hostname
    incl, excl = parse_patterns(app.scope_include), parse_patterns(app.scope_exclude)
    home = base + "/"
    urls = [home] if in_scope(home, incl, excl) else []
    row = latest_good(ctx.db, app.id, "page_visit")
    calls: list[str] = []
    for page in ((row.data if row else None) or {}).get("pages", []):
        for u in page.get("api_calls", []):
            # Include patterns are about pages, so only exclude applies to API calls (as re_probe).
            if u not in calls and urlsplit(u).hostname == host and in_scope(u, [], excl):
                calls.append(u)
    return (urls + calls)[:MAX_URLS], bool(calls)


def run_cors(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    base = app_url.rstrip("/")
    try:
        check_url_resolved(base + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    urls, had_calls = targets(ctx, base)
    host = urlsplit(base).hostname or ""
    seens: list[Seen] = []
    with guarded_client(
        app.allowed_ports,
        timeout=15,
        max_redirects=3,
        only_hosts=[host],
        scoped_header=header_for(app),
    ) as client:
        block = first_block(client, urls[0]) if urls else None
        if block is not None:
            # The firewall's answer carries no CORS header of the app's: nothing to judge.
            save_blocked(ctx, SOURCE, block)
            return
        for url in urls:
            s = probe(client, url)
            if s is not None:
                seens.append(s)
    findings = findings_for(base, seens)
    asked = {s.url for s in seens}
    data: dict[str, Any] = {
        "asked": len(seens),
        "api_calls": had_calls,
        "origin_sent": FOREIGN,
    }

    def keep_open(f: Any) -> bool:
        # A kind seen earlier at an address this run didn't ask (no page visit, excluded, down)
        # stays open: not asking proves nothing.
        urls_then = (f.evidence or {}).get("urls") or []
        return bool(urls_then) and not set(urls_then) & asked

    save(ctx, SOURCE, findings, data, keep_open=keep_open)
