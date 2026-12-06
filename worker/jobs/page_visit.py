"""One logged-out Playwright visit per key page (no consent clicked). Feeds the script
inventory, cookies and their flags, mixed content, and the JS file list for the key scan.

Also: what the page keeps in browser storage (key names and the kind of data, never values) and
the data flow map (each third party, its owner and its server's country, EU or not).
Chromium starts for this job and stops after it (heavy job: one at a time), behind the SSRF
guard (worker.jobs.guarded_browser). It also builds the visitor data map: which script sends
which kind of data to which company (worker.jobs.data_map), with two short consent visits
that say no and yes to the consent banner (worker.jobs.consent_visit).
A page the site's firewall answered (a challenge or block page, core.host_block.visit_block) is
never read as the site: with every page blocked the visit ends as "couldn't check"
(worker.jobs.visit_block) and the last good visit stays the stored picture.
Afterwards it downloads the lazy chunks those scripts point at (worker.jobs.lazy_chunks). It also
keeps a names-and-counts summary of what the rendered DOM exposes (worker.jobs.re_exposure.dom).
Uses: playwright, core (targets, request_header, host_block), app.services.check_results,
worker.jobs.app_header, worker.jobs.guarded_browser, worker.jobs.consent_visit,
worker.jobs.data_map, worker.jobs.cookie_names,
worker.jobs.entities, worker.jobs.js_cache, worker.jobs.lazy_chunks, worker.jobs.page_findings,
worker.jobs.re_exposure.dom, worker.jobs.save, worker.jobs.visit_block, worker.queue.
Used by: worker.jobs (kind "page_visit"); queues "js_checks" when done.
"""

import contextlib
import hashlib
import logging
import time
from typing import Any
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page

from app.services.check_results import latest_good
from core.findings import FindingIn
from core.host_block import visit_block
from core.request_header import ScopedHeader
from core.scope import in_scope, outside_scope, parse_patterns
from core.targets import TargetBlocked, check_url
from worker import queue
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.consent_visit import consent_visits
from worker.jobs.cookie_names import cookie_label
from worker.jobs.data_map.analyse import Sighting, analyse
from worker.jobs.data_map.build import AFTER_NO, build
from worker.jobs.data_map.capture import Capture
from worker.jobs.data_map.findings import data_map_findings
from worker.jobs.data_map.known import Known, known_values
from worker.jobs.entities import entity_for, is_third_party
from worker.jobs.guarded_browser import Guard, block_web_sockets, guarded_context
from worker.jobs.js_cache import MAX_JS_BYTES, MAX_JS_FILES, js_cache_dir, kept_body
from worker.jobs.lazy_chunks import fetch_chunks
from worker.jobs.page_findings import (
    cookie_findings,
    data_flow,
    mixed_content_findings,
    outside_eu_finding,
    script_findings,
    storage_findings,
    storage_items,
)
from worker.jobs.re_exposure import dom
from worker.jobs.save import save
from worker.jobs.visit_block import BODY_BYTES, as_data, save_blocked, sentence

log = logging.getLogger("secflash.page_visit")
SOURCE = "page_visit"
SENSITIVE_WORDS = ("login", "signin", "sign-in", "checkout", "payment", "pay", "account", "cart")

# Reads browser storage after the page loaded. Values are only classified in the worker and then
# dropped: what is stored is the key, where, and what kind of data it looked like.
STORAGE_JS = """async () => {
  const dump = (s) => {
    const o = {}
    try {
      for (let i = 0; i < s.length; i++) {
        const k = s.key(i)
        o[k] = String(s.getItem(k)).slice(0, 4000)
      }
    } catch (e) {}
    return o
  }
  let idb = []
  try { idb = (await indexedDB.databases()).map((d) => d.name).filter(Boolean) } catch (e) {}
  return { local: dump(window.localStorage), session: dump(window.sessionStorage), idb }
}"""


def _dom_summary(page: Page, app_host: str) -> dict[str, Any]:
    """What the rendered DOM hands a reader (state blobs, hidden fields, comments, hidden admin
    links), as names and counts only. The HTML itself is never stored."""
    return dom.summarize(page.content(), page.evaluate(dom.DOM_JS) or {}, app_host, page.url)


def _sensitive(page: Page, url: str) -> bool:
    try:
        has_form = page.evaluate(
            "() => !!document.querySelector('input[type=password], "
            "input[autocomplete*=cc-], input[name*=card i]')"
        )
    except PlaywrightError:
        has_form = False
    path = urlsplit(url).path.lower()
    return bool(has_form) or any(w in path for w in SENSITIVE_WORDS)


def visit(
    page_url: str,
    app_host: str,
    allowed_ports: list[int],
    header: ScopedHeader | None = None,
    known: list[Known] | None = None,
) -> dict[str, Any]:
    """Load one page in a fresh browser context. Returns everything the checks need. header: the
    app's custom request header, sent only to the app's own origin (see Guard). known: values
    looked for in what the page sends to other companies (worker.jobs.data_map.known)."""
    guard = Guard(allowed_ports, header)
    scripts: list[dict[str, Any]] = []
    requests: list[dict[str, Any]] = []
    doc: dict[str, Any] = {}  # the page's own answer: the last main-frame document
    with guarded_context(guard) as context:
        page = context.new_page()
        block_web_sockets(page)
        capture = Capture(context, page, app_host)

        def on_response(resp: Any) -> None:
            req = resp.request
            if req.url[:300] in guard.blocked:
                return  # the proxy's refusal, not the app's response
            host = urlsplit(req.url).hostname or ""
            requests.append(
                {
                    "url": req.url[:500],
                    "type": req.resource_type,
                    "host": host,
                    "third_party": is_third_party(host, app_host),
                    "status": resp.status,
                }
            )
            if req.is_navigation_request() and req.frame == page.main_frame:
                with contextlib.suppress(PlaywrightError):
                    doc.update(status=resp.status, headers=resp.all_headers(), body=b"")
                    doc["body"] = resp.body()[:BODY_BYTES]
            if req.resource_type != "script" or 300 <= resp.status < 400:
                return  # a redirect hop isn't the script; the final response is
            try:
                body = resp.body()
            except PlaywrightError:
                body = b""
            in_main = req.frame == page.main_frame if req.frame else False
            scripts.append(
                {
                    "url": req.url[:1000],
                    "host": host,
                    "third_party": is_third_party(host, app_host),
                    "owner": (entity_for(host) or {}).get("name", ""),
                    "category": (entity_for(host) or {}).get("category", ""),
                    "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "in_main_frame": bool(in_main),
                    "body": kept_body(scripts, body),
                }
            )

        page.on("response", on_response)
        started = time.monotonic()
        resp = page.goto(page_url, wait_until="load", timeout=30_000)
        with contextlib.suppress(PlaywrightError):
            page.wait_for_load_state("networkidle", timeout=8_000)
        final_url = page.url
        if not guard.allows(final_url):
            raise TargetBlocked(f"redirected to a blocked address: {final_url[:200]}")
        status = doc.get("status") or (resp.status if resp else None)
        block = visit_block(
            status, doc.get("headers") or {}, doc.get("body") or b"", [s["url"] for s in scripts]
        )
        if block is not None:
            # The firewall's page, not the site: nothing on it is read.
            found = as_data(block, page_url, status)
            return {"url": page_url, "final_url": final_url, "block": found}
        sensitive = _sensitive(page, final_url)
        inline_scripts = page.evaluate(
            "() => Array.from(document.scripts).filter(s => !s.src).map(s => s.text)"
        )
        cookies = context.cookies()
        try:
            dom_summary = _dom_summary(page, app_host)
        except PlaywrightError:
            dom_summary = None
        try:
            storage = page.evaluate(STORAGE_JS)
        except PlaywrightError:
            storage = {}
        load_ms = round((time.monotonic() - started) * 1000)
        # Request contents are looked at here, in memory, and dropped: only kinds of data stay.
        sightings = analyse(
            capture.sent(),
            page_url=final_url,
            phase="before",
            app_host=app_host,
            known=known or [],
            cookies=cookies,
        )
    return {
        "url": page_url,
        "final_url": final_url,
        "status": status,
        "block": None,
        "sensitive": sensitive,
        "scripts": scripts,
        "inline_scripts": inline_scripts[:50],
        "requests": requests,
        "cookies": cookies,
        "blocked": guard.blocked,
        "load_ms": load_ms,
        "storage": storage,
        "host_ips": dict(guard.ips),
        "dom": dom_summary,
        "sightings": sightings,
        "skipped": capture.skipped,
    }


def _known(app: Any) -> list[Known]:
    """What we know about the test account: its login name, an email or a user name. A header
    login's "user" is a header name, not a person."""
    user = app.test_login_user if app.test_login_type != "header" else None
    return known_values({"email" if "@" in (user or "") else "user_id": user})


def _previous_hosts(ctx: JobContext) -> dict[str, set[str]] | None:
    prev = latest_good(ctx.db, ctx.app.id, SOURCE)
    if prev is None:
        return None
    return {
        p["url"]: {s["host"] for s in p.get("scripts", []) if s.get("third_party")}
        for p in prev.data.get("pages", [])
    }


def run_page_visit(ctx: JobContext) -> None:
    app = ctx.app
    app_url, app_host = site_of(app)
    try:
        check_url(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    prev = _previous_hosts(ctx)
    cache = js_cache_dir()
    findings: list[FindingIn] = []
    pages_out: list[dict[str, Any]] = []
    js_files: list[dict[str, Any]] = []
    errors: list[str] = []
    failed: list[str] = []
    blocked: list[dict[str, Any]] = []  # pages the site's firewall answered instead of the site
    all_flows: list[dict[str, Any]] = []
    known = _known(app)
    ports = list(app.allowed_ports or [])
    sightings: list[Sighting] = []
    host_ips: dict[str, str] = {}
    skipped = 0
    inc = parse_patterns(app.scope_include)
    excl = parse_patterns(app.scope_exclude)
    outside = outside_scope(app.scope_include, app.scope_exclude)
    page_urls = [
        u for u in ([p.url for p in app.pages] or [app_url + "/"]) if in_scope(u, inc, excl)
    ]
    if not page_urls:
        raise JobSkipped("every key page is outside the scan scope")
    for page_url in page_urls:
        try:
            v = visit(page_url, app_host, ports, header_for(app), known)
        except (PlaywrightError, TargetBlocked) as exc:
            errors.append(f"{page_url}: {str(exc).splitlines()[0][:300]}")
            failed.append(page_url)
            continue
        if v["block"] is not None:
            errors.append(f"{page_url}: {sentence(v['block'])}")
            failed.append(page_url)
            blocked.append(v["block"])
            continue
        stored = storage_items(v.get("storage") or {})
        sightings += v["sightings"]
        host_ips.update(v.get("host_ips") or {})
        skipped += v["skipped"]
        flows = data_flow(v["requests"], v.get("host_ips") or {})
        seen = {x["host"] for x in all_flows}
        all_flows.extend(f for f in flows if f["host"] not in seen)
        findings += storage_findings(page_url, stored)
        findings += cookie_findings(page_url, v["final_url"], app_host, v["cookies"])
        findings += mixed_content_findings(page_url, v["final_url"], v["requests"])
        # A page the last visit didn't cover has no baseline, like a first scan.
        findings += script_findings(
            page_url, v["sensitive"], v["scripts"], prev.get(page_url) if prev else None
        )
        for s in v["scripts"]:
            if len(js_files) < MAX_JS_FILES and s["body"]:
                (cache / f"{s['sha256']}.js").write_bytes(s["body"])
                js_files.append({"url": s["url"], "sha256": s["sha256"], "page": page_url})
        for i, text in enumerate(v["inline_scripts"]):
            body = text.encode()[:MAX_JS_BYTES]
            if body.strip() and len(js_files) < MAX_JS_FILES:
                sha = hashlib.sha256(body).hexdigest()
                (cache / f"{sha}.js").write_bytes(body)
                js_files.append({"url": f"{page_url}#inline-{i}", "sha256": sha, "page": page_url})
        pages_out.append(
            {
                "url": page_url,
                "final_url": v["final_url"],
                "status": v["status"],
                "sensitive": v["sensitive"],
                "load_ms": v["load_ms"],
                "blocked": v["blocked"],
                "scripts": [{k: s[k] for k in s if k != "body"} for s in v["scripts"]],
                "cookies": [
                    {
                        k: c.get(k)
                        for k in (
                            "name",
                            "domain",
                            "path",
                            "expires",
                            "secure",
                            "httpOnly",
                            "sameSite",
                        )
                    }
                    | {
                        "third_party": is_third_party(c.get("domain", "").lstrip("."), app_host),
                        "owner": (entity_for(c.get("domain", "").lstrip(".")) or {}).get(
                            "name", ""
                        ),
                    }
                    | cookie_label(str(c.get("name") or ""))
                    for c in v["cookies"]
                ],
                "third_party_hosts": sorted({r["host"] for r in v["requests"] if r["third_party"]}),
                "storage": stored,
                "dom": v.get("dom"),
                "data_flow": flows,
                "idb": list((v.get("storage") or {}).get("idb") or [])[:20],
                "requests": len(v["requests"]),
                # Same-origin API calls (URLs only), for the RE exposure probe.
                "api_calls": [
                    r["url"]
                    for r in v["requests"]
                    if r["type"] in ("xhr", "fetch") and not r["third_party"]
                ][:20],
            }
        )
    then = (ctx.job.payload.get("then") or []) if ctx.job else []
    if not pages_out and blocked:
        # No page got past the firewall: couldn't check. The checks that read this visit say so.
        save_blocked(ctx, SOURCE, blocked[0])
        _queue_readers(ctx, then)
        return
    if not pages_out:
        raise RuntimeError("no page could be visited: " + "; ".join(errors[:3]))
    # Chunks the pages didn't load (admin, settings) are where private code often sits. The
    # browser is closed by now; these are plain guarded GETs.
    lazy, lazy_tries = fetch_chunks(cache, js_files, app_host, ports, MAX_JS_BYTES)
    js_files += lazy
    findings += outside_eu_finding(app_url, all_flows)
    # Consent: say no, then yes, on the pages that were reached (worker.jobs.consent_visit).
    reached = [p["url"] for p in pages_out]
    selectors = (app.consent_reject_selector or "", app.consent_accept_selector or "")
    asked = consent_visits(reached, app_host, ports, header_for(app), known, selectors)
    data_map = build(
        sightings + asked.sightings,
        app_host=app_host,
        host_ips=host_ips | asked.host_ips,
        consent=asked.consent,
        searched=[k.kind for k in known],
        skipped=skipped + asked.skipped,
    )
    findings += data_map_findings(app_url, data_map)
    # A new script source is in this visit's baseline, so it isn't reported again; it stays
    # open while the page still loads it (ignore it once you know it's yours).
    still_loaded = {
        f"{p['url']}#script-host={s['host']}"
        for p in pages_out
        for s in p["scripts"]
        if s["third_party"]
    }
    # A consent visit that broke, or found no button to say no with, says nothing about what a
    # no stops.
    said_no = asked.consent["said_no"] and "error" not in asked.consent
    save(
        ctx,
        SOURCE,
        findings,
        {
            "pages": pages_out,
            "js_files": js_files,
            "errors": errors,
            "lazy_chunks": {"found": len(lazy), "tried": lazy_tries},
            "data_map": data_map,
            "blocked_pages": blocked,
        },
        unchecked_pages=failed,
        unchecked_checks=[] if said_no else [AFTER_NO],
        # Issues on excluded pages stay open: the visit no longer looks there (core.scope).
        keep_open=lambda f: (
            (f.check_id == "scripts.new_third_party" and f.location in still_loaded)
            or outside(f.location)
        ),
    )
    _queue_readers(ctx, then)


def _queue_readers(ctx: JobContext, then: list[str]) -> None:
    """The checks that read this visit: always the JS ones, plus any the scan picked (re_probe)."""
    scan_id = ctx.scan.id if ctx.scan else None
    for kind in dict.fromkeys(["js_checks", "re_static", *then]):
        queue.enqueue(ctx.db, kind, {"app_id": ctx.app.id}, scan_id=scan_id)
