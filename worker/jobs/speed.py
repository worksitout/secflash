"""Speed: PageSpeed Insights lab tests (Lighthouse on Google's servers, median of 3 runs per page
and device) and real-user data from CrUX per device. One Google key, set in Settings. By
default a scan measures mobile and desktop, for performance, accessibility and best practices
(never SEO); per-scan options can narrow it (strategy "mobile"/"desktop"/"both", categories) and
name the pages (picked in the New scan pop-up; checked by the api). Without a page list the
saved pages are measured, legal pages (privacy, terms...) left out (core.speed_pages).

The PSI calls run up to 10 at a time (worker.jobs.speed_runner); the results are written here,
on the job's thread, once they are all back. Nothing heavy runs on the box. PSI fetches the page
from Google, so it can't reach internal addresses; each page URL still goes through the SSRF
guard's checks first.
Uses: httpx, app.models (SpeedRun, Finding), app.services.settings, core.targets, core.scope,
core.speed_pages, worker.jobs.speed_parse, worker.jobs.speed_runner, worker.jobs.http_errors.
Used by: worker.jobs.
"""

from typing import Any

import httpx
from sqlalchemy import select

from app.models import Finding, SpeedRun
from app.services.settings import get_setting
from core.findings import FindingIn
from core.scope import split_by_scope
from core.speed_pages import MAX_PAGES, default_pages, on_origin
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.http_errors import http_error_text
from worker.jobs.save import save
from worker.jobs.speed_parse import (
    AUDIT_PREFIX,
    CRUX_THRESHOLDS,
    FORM_FACTOR,
    LAB_THRESHOLDS,
    RUNS,
    audit_findings,
    carry_unmeasured,
    crux_findings,
    devices_of,
    lab_findings,
    merge_devices,
    pick_median,
    summarise,
)
from worker.jobs.speed_runner import CONCURRENCY, Call, Outcome, PsiError, run_calls

__all__ = [
    "CRUX_THRESHOLDS",
    "CRUX_URL",
    "LAB_THRESHOLDS",
    "PSI_URL",
    "crux_findings",
    "pick_median",
    "run_speed",
    "summarise",
]

SOURCE = "speed"
PSI_URL = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
CRUX_URL = "https://chromeuxreport.googleapis.com/v1/records:queryRecord"
STRATEGIES = ("mobile", "desktop")
# Lighthouse categories a scan may ask PSI for. SEO is not part of SecFlash.
ALLOWED_CATEGORIES = ("performance", "accessibility", "best-practices")
DEFAULT_CATEGORIES = ALLOWED_CATEGORIES


def run_psi(
    client: httpx.Client,
    url: str,
    key: str,
    strategy: str = "mobile",
    categories: tuple[str, ...] = ("performance",),
) -> dict[str, Any]:
    # A list of tuples so `category` can repeat, one per Lighthouse category requested.
    params: list[tuple[str, str | int | float | bool | None]] = [
        ("url", url),
        ("strategy", strategy),
        ("key", key),
    ]
    params += [("category", c) for c in categories]
    r = client.get(PSI_URL, params=params)
    if r.status_code != 200:
        try:
            msg = r.json().get("error", {}).get("message", r.text[:200]) if r.content else ""
        except ValueError:  # an HTML error page, not Google's JSON
            msg = r.text[:200]
        raise PsiError(r.status_code, msg)
    return summarise(r.json())


def query_crux(
    client: httpx.Client, key: str, form_factor: str = "PHONE", **target: str
) -> dict[str, Any] | None:
    r = client.post(CRUX_URL, params={"key": key}, json={**target, "formFactor": form_factor})
    # 404: not enough real-user data yet. 403: the key doesn't have the CrUX API turned on; it's
    # optional, so that is no data rather than a problem worth telling the user about.
    if r.status_code in (403, 404):
        return None
    r.raise_for_status()
    return dict(r.json().get("record", {}).get("metrics", {}))


def scan_options(opts: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(strategies, categories) from the scan's speed options. No strategy means both devices
    (older scans asked for one); no categories means all three. SEO and unknown names are dropped;
    a list with nothing left keeps performance, so the run still measures something."""
    raw = opts.get("strategy")
    strategies = (raw,) if raw in STRATEGIES else STRATEGIES
    chosen = opts.get("categories")
    if isinstance(chosen, list):
        categories = tuple(c for c in ALLOWED_CATEGORIES if c in chosen) or ("performance",)
    else:
        categories = DEFAULT_CATEGORIES
    return strategies, categories


def page_list(ctx: JobContext, opts: dict[str, Any]) -> list[str]:
    """The pages to measure: the scan's own list (only pages on the app's origin, at most
    MAX_PAGES; the api already refused anything else), else the saved pages without legal ones."""
    app = ctx.app
    url, _ = site_of(app)
    picked = opts.get("pages")
    if isinstance(picked, list):
        urls = [u for u in picked if isinstance(u, str) and on_origin(u, url)]
        if urls:
            return list(dict.fromkeys(urls))[:MAX_PAGES]
    return default_pages([(p.url, p.label) for p in app.pages], url)


def _store(ctx: JobContext, page: str, strategy: str, runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Save the median run of a page on one device (on the job's thread) and return it."""
    med = pick_median(runs)
    ctx.db.add(
        SpeedRun(
            app_id=ctx.app.id,
            scan_id=ctx.scan.id if ctx.scan else None,
            page_url=page,
            strategy=strategy,
            score=med["score"],
            lcp_ms=med["lcp_ms"],
            fcp_ms=med["fcp_ms"],
            tbt_ms=med["tbt_ms"],
            cls=med["cls"],
            si_ms=med["si_ms"],
            total_bytes=med["total_bytes"],
            details={
                "run_scores": [r["score"] for r in runs],
                "category_scores": med.get("category_scores", {}),
                "opportunities": med["opportunities"],
                "third_party": med["third_party"],
                "passed_audits": med.get("passed_audits", {}),
            },
        )
    )
    return med


def _runs_of(outcomes: list[Outcome], strategy: str, page: str) -> list[dict[str, Any]]:
    """The successful runs of one page on one device, in run order."""
    return [
        o.result
        for o in outcomes
        if o.result is not None and o.call.strategy == strategy and o.call.page == page
    ]


def run_speed(ctx: JobContext) -> None:
    key = get_setting(ctx.db, "google_api_key")
    if not key:
        # Nothing was measured: keep every open speed issue as it is (a prefix "" matches all).
        save(
            ctx,
            SOURCE,
            [],
            {"skipped": "Add your Google API key in Integrations."},
            unchecked_checks=[""],
        )
        return
    app = ctx.app
    app_url, _ = site_of(app)
    opts: dict[str, Any] = (ctx.job.payload.get("options") or {}) if ctx.job else {}
    strategies, categories = scan_options(opts)
    found: list[FindingIn] = []
    pages: list[dict[str, Any]] = []
    errors: list[str] = []
    failed: set[str] = set()
    measured: set[str] = set()
    crux_failed = False
    page_urls, out_of_scope = split_by_scope(
        page_list(ctx, opts), app.scope_include, app.scope_exclude
    )
    if not page_urls:
        raise JobSkipped("every key page is outside the scan scope")
    crux_by_device: dict[str, dict[str, Any]] = {}
    limits = httpx.Limits(max_connections=CONCURRENCY + 2, max_keepalive_connections=CONCURRENCY)
    with httpx.Client(timeout=120, limits=limits) as client:
        for page in page_urls:
            try:
                check_url_resolved(page, app.allowed_ports)
            except TargetBlocked as exc:
                raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
        calls = [Call(s, p, n) for s in strategies for p in page_urls for n in range(RUNS)]
        outcomes = run_calls(calls, lambda c: run_psi(client, c.page, key, c.strategy, categories))
        errors += [o.error for o in outcomes if o.error]
        for strategy in strategies:
            ok_pages = 0
            for page in page_urls:
                runs = _runs_of(outcomes, strategy, page)
                if not runs:
                    failed.add(page)
                    continue
                med = _store(ctx, page, strategy, runs)
                ok_pages += 1
                found += lab_findings(page, med, strategy) + audit_findings(page, med, strategy)
                pages.append({"url": page, "strategy": strategy, "score": med["score"]})
            if ok_pages:
                measured.add(strategy)
            form_factor, device = FORM_FACTOR[strategy]
            crux: dict[str, Any] = {}
            try:
                origin = query_crux(client, key, form_factor, origin=app_url)
                crux["origin"] = origin
                if origin:
                    found += crux_findings(app_url, origin, device, strategy)
                # Per-page CrUX for chosen pages, not for the home page used as a fallback.
                chosen = bool(app.pages) or isinstance(opts.get("pages"), list)
                for page in (page_urls if chosen else [])[:5]:
                    crux.setdefault("pages", {})[page] = query_crux(
                        client, key, form_factor, url=page
                    )
            except httpx.HTTPError as exc:
                errors.append(f"CrUX ({strategy}): {http_error_text(exc)}")
                crux_failed = True
            crux_by_device[strategy] = crux
    if not pages and errors:
        raise RuntimeError("; ".join(errors[:3]))
    tested = set(page_urls)
    existing = {
        f.fingerprint: f.evidence or {}
        for f in ctx.db.scalars(
            select(Finding).where(
                Finding.app_id == app.id, Finding.source == SOURCE, Finding.status == "open"
            )
        )
    }
    findings = carry_unmeasured(merge_devices(found), existing, measured, app.id)
    unchecked = ["crux."] if crux_failed else []
    if "performance" not in categories:
        unchecked += ["speed.lh.", "speed.lcp", "speed.tbt", "speed.cls"]
    unchecked += [p for c, p in AUDIT_PREFIX.items() if c not in categories]
    save(
        ctx,
        SOURCE,
        findings,
        {
            "pages": pages,
            # The mobile CrUX numbers (what the Speed page shows), and both devices.
            "crux": crux_by_device.get("mobile") or next(iter(crux_by_device.values()), {}),
            "crux_by_device": crux_by_device,
            "errors": errors,
            "strategy": strategies[0] if len(strategies) == 1 else "both",
            "strategies": [s for s in strategies if s in measured],
            "categories": list(categories),
        },
        # Pages that failed or were taken out of scope weren't looked at: their issues stay.
        unchecked_pages=sorted(failed) + out_of_scope,
        unchecked_checks=unchecked,
        keep_open=lambda f: (
            # A run on one device says nothing about an issue seen on the other.
            (
                f.check_id.startswith(("speed.", "crux."))
                and not set(devices_of(f.evidence)) <= measured
            )
            # Nor does a run that left a page out (not picked this time) about that page.
            or (f.check_id.startswith("speed.") and f.location not in tested)
        ),
    )
