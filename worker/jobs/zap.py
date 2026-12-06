"""Deep security scan with OWASP ZAP (Apache-2.0). zap_baseline: spider + passive checks, any app.
zap_full: active attacks, warned before each run, never over MCP, best on staging; can use the test
account, OpenAPI file and GraphQL schema. ZAP runs only for the scan, via zap-control (rule 16); all
its traffic goes through the guarded proxy and stays on the app's own hosts (rule 14).
Uses: zap_plan, zap_parse, zap_filter, zapcontrol, guard_proxy. Used by: worker.jobs (both kinds).
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select

from app.models import CheckResult, Finding
from app.security.crypto import decrypt
from core import zap_options
from core.checks import zap_needs_active
from core.config import get_settings
from core.scope import outside_scope, parse_patterns
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.guard_proxy import GuardProxy, HostGuard
from worker.jobs.save import save
from worker.jobs.zap_filter import clean as clean_report
from worker.jobs.zap_parse import parse_zap_report, plugin_ids, tag_scan_type
from worker.jobs.zap_plan import build_plan
from worker.jobs.zapcontrol import ZapControlError, run_zap_plan

SOURCE = "zap"


def scan_hosts(app_host: str, *urls: str | None) -> set[str]:
    """The hosts ZAP may reach: the app's, plus the login page's, the OpenAPI file's and the
    GraphQL endpoint's when they are URLs. Anything else (a link off-site, a third-party script)
    is never attacked."""
    hosts = {app_host.lower()}
    for u in urls:
        if u and u.startswith(("http://", "https://")):
            hosts.add((urlsplit(u).hostname or "").lower())
    hosts.discard("")
    return hosts


def _size(mb: object) -> str:
    """zap-control's memory limit in words: 2048 -> "2 GB", 1536 -> "1.5 GB"."""
    if not isinstance(mb, int) or mb <= 0:
        return "unknown"
    return f"{mb / 1024:g} GB" if mb >= 1024 else f"{mb} MB"


def run_zap(ctx: JobContext, mode: str) -> None:
    app = ctx.app
    app_url, app_host = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc

    settings = get_settings()
    # Skip before touching the shared work folder: without zap-control there is nothing to run,
    # and the folder may not exist or be writable on a box without ZAP.
    if not settings.zap_control_url:
        raise JobSkipped("ZAP is not configured on this server (ZAP_CONTROL_URL unset)")
    work = Path(settings.zap_work_dir)
    work.mkdir(parents=True, exist_ok=True)
    plan_file = work / f"plan-{ctx.scan.id if ctx.scan else 'x'}.yaml"
    report_file = work / f"report-{ctx.scan.id if ctx.scan else 'x'}.json"
    report_in_zap = f"/zap/wrk/{report_file.name}"
    passive_file = work / f"{report_file.stem}-passive.json"

    # Cleaned again here: a job queued before the options existed, or by hand, gets the defaults.
    options = zap_options.normalize((ctx.job.payload.get("options") if ctx.job else None), mode)
    test_pass = (
        decrypt(app.test_login_pass_enc)
        if (options.get("logged_in") and app.test_login_pass_enc)
        else None
    )
    header = header_for(app)
    openapi = app.openapi_path if options.get("import_api") else None
    graphql = app.graphql_url if options.get("import_graphql") else None
    guard = HostGuard(
        list(app.allowed_ports or []),
        only_hosts=scan_hosts(
            app_host, app.test_login_url if test_pass else None, openapi, graphql
        ),
    )

    # Bind the guard proxy on all interfaces so the ZAP container can reach it at worker:<port>;
    # it still only connects outward to SSRF-checked addresses.
    with GuardProxy(guard.allows, list(app.allowed_ports or []), host="0.0.0.0") as proxy:  # noqa: S104
        plan = build_plan(
            app_url,
            app_host,
            mode=mode,
            proxy_host=settings.worker_hostname,
            proxy_port=proxy.port,
            report_path=report_in_zap,
            passive_report_path=f"/zap/wrk/{passive_file.name}" if mode == "full" else None,
            max_minutes=options["max_minutes"],
            ajax=options["ajax"],
            strength=options.get("strength", zap_options.DEFAULT_STRENGTH),
            speed=options["speed"],
            tech=options["tech"],
            tests=options.get("tests"),
            sensitivity=options["sensitivity"],
            graphql=graphql,
            test_login_url=app.test_login_url if test_pass else None,
            test_login_user=app.test_login_user if test_pass else None,
            test_login_pass=test_pass,
            test_login_type=app.test_login_type or "form",
            openapi=openapi,
            include=parse_patterns(app.scope_include),
            exclude=parse_patterns(app.scope_exclude),
            custom_header=(header.name, header.value) if header else None,
            logged_in=bool(options.get("logged_in")),
        )
        plan_file.write_text(json.dumps(plan), encoding="utf-8")
        try:
            result = run_zap_plan(
                f"/zap/wrk/{plan_file.name}", timeout=options["max_minutes"] * 60 + 120
            )
        except ZapControlError as exc:
            raise JobSkipped(f"ZAP could not run: {exc}") from exc
        finally:
            # It holds the test account's password and the custom header's value.
            plan_file.unlink(missing_ok=True)

    passive_ids: set[str] | None = None
    if passive_file.exists():
        passive_ids = plugin_ids(json.loads(passive_file.read_text(encoding="utf-8")))
        passive_file.unlink(missing_ok=True)
    if result.get("oom_killed"):
        report_file.unlink(missing_ok=True)  # cut short: whatever it holds is partial
        raise RuntimeError(f"ZAP ran out of memory (limit {_size(result.get('mem_limit_mb'))})")
    if not report_file.exists():
        if result.get("exit") == 137:  # SIGKILL: most often memory, though Docker didn't say so
            raise RuntimeError("ZAP was killed (exit 137, likely out of memory) before its report")
        raise RuntimeError(f"ZAP finished (exit {result.get('exit')}) but wrote no report")
    report = json.loads(report_file.read_text(encoding="utf-8"))
    sure_only = options["sensitivity"] == "sure"
    cleaned = clean_report(report, _headers_pages(ctx))
    findings = parse_zap_report(cleaned.report, sure_only=sure_only)
    for item in findings:
        item.evidence["mode"] = mode  # the mode that last saw it
    tag_scan_type(findings, mode, passive_ids)
    report_file.unlink(missing_ok=True)
    save(
        ctx,
        SOURCE,
        findings,
        {
            "mode": mode,
            "exit": result.get("exit"),
            # Unique URLs with a count: one URL retried many times is one line.
            "blocked": guard.blocked_counts(),
            "blocked_total": len(guard.blocked),
            # Header alerts left out (zap_filter) per plugin, and the firewall that challenged
            # ZAP: its block pages lack the app's headers, so later results may be unreliable.
            "filtered": cleaned.dropped,
            "host_block": cleaned.block.as_dict() if cleaned.block else None,
            "challenged": cleaned.challenged[:20],
        },
        keep_open=_with_scope(
            _keep_open(mode, sure_only), outside_scope(app.scope_include, app.scope_exclude)
        ),
    )


def _headers_pages(ctx: JobContext) -> list[dict[str, Any]]:
    """The pages the headers check of this scan fetched, with their headers ([] when it didn't
    run in this scan: another scan's headers may no longer be the site's)."""
    if ctx.scan is None:
        return []
    result = ctx.db.scalar(
        select(CheckResult)
        .where(CheckResult.scan_id == ctx.scan.id, CheckResult.source == "headers")
        .order_by(CheckResult.id.desc())
        .limit(1)
    )
    return list((result.data or {}).get("pages") or []) if result else []


def _with_scope(
    keep: Callable[[Finding], bool] | None, outside: Callable[[str], bool]
) -> Callable[[Finding], bool]:
    """Also keep open the issues on paths the scan scope now leaves out: ZAP no longer crawls
    there, so not seeing them proves nothing (core.scope)."""
    return lambda f: outside(f.location) or (keep is not None and keep(f))


def _keep_open(mode: str, sure_only: bool) -> Callable[[Finding], bool] | None:
    """Which open ZAP findings this run may not close by not seeing them. A baseline (passive) run
    can't see what the active scan found, so only a full run may mark those fixed (a full run runs
    the passive rules too, so it may close both kinds). With "only sure findings" ZAP's guesses
    are hidden on purpose, so a guess not shown is not a guess fixed."""
    if mode == "full" and not sure_only:
        return None

    def keep(f: Finding) -> bool:
        ev = f.evidence or {}
        return (mode != "full" and zap_needs_active(ev)) or (sure_only and bool(ev.get("possible")))

    return keep


def run_zap_baseline(ctx: JobContext) -> None:
    run_zap(ctx, "baseline")


def run_zap_full(ctx: JobContext) -> None:
    run_zap(ctx, "full")
