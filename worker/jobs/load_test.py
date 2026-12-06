"""Load test with Locust (MIT), as a subprocess so its gevent patching never touches the worker,
through the guarded proxy (SSRF guard). Capped by App settings, at most 2000 visitors for 15 minutes
on the shared 4 GB box. A firewall block stops the test at once and says so; otherwise a finding at
5% real failures (no answer, 5xx) or 3 s p95. The custom header goes to the app's origin only.
Uses: subprocess (locust), load_locustfile, core.host_block, guard_proxy. Used by: worker.jobs.
"""

import csv
import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binary, generated locustfile, no shell)
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import core.host_block
from core.findings import Category, FindingIn, Severity
from core.host_block import HostBlock
from core.request_header import ScopedHeader, origin_of, redact
from core.scope import in_scope, parse_patterns
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.guard_proxy import GuardProxy, HostGuard
from worker.jobs.host_blocks import allow_steps, note_block, what, who
from worker.jobs.load_locustfile import LOCUSTFILE
from worker.jobs.save import save

# The box is the load generator, so true tens of thousands need a dedicated Locust box. The result
# keeps the planned visitors and seconds apart from what really ran (the most visitors running at
# once, the time it ran): a slow ramp or an early stop never reaches the plan.
SOURCE = "load_test"
FAIL_THRESHOLD = 0.05  # 5% real failures
P95_THRESHOLD_MS = 3000
STOP_AFTER_BLOCKED = 10  # blocked answers in a row that end the test
BLOCKED_SHARE = 0.5  # or: at least this share of all answers was blocked


def _paths(app_url: str, pages: list[str]) -> list[str]:
    base = app_url.rstrip("/")
    out = []
    for url in pages or [base + "/"]:
        path = (url[len(base) :] or "/") if url.startswith(base) else (urlsplit(url).path or "/")
        out.append(path)
    return out or ["/"]


def header_env(header: ScopedHeader | None) -> dict[str, str]:
    """The custom request header for the Locust subprocess, through its environment only."""
    if header is None:
        return {}
    return {
        "SF_HDR_NAME": header.name,
        "SF_HDR_VALUE": header.value,
        "SF_HDR_ORIGIN": origin_of(header.origin),
    }


def locustfile(paths: list[str], out: Path) -> str:
    return (
        LOCUSTFILE.replace("__PATHS__", repr(paths))
        .replace("__OUT__", repr(str(out)))
        .replace("__STOP__", str(STOP_AFTER_BLOCKED))
    )


def parse_stats(stats_csv: Path) -> dict[str, Any] | None:
    """The Aggregated row of Locust's stats CSV: requests, failures, rps, median, p95."""
    if not stats_csv.exists():
        return None
    with stats_csv.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    agg = next((r for r in rows if r.get("Name") == "Aggregated"), None)
    if agg is None:
        return None

    def num(key: str) -> float:
        try:
            return float(agg.get(key, "0") or 0)
        except ValueError:
            return 0.0

    requests = num("Request Count")
    failures = num("Failure Count")
    return {
        "requests": int(requests),
        "failures": int(failures),
        "error_rate": (failures / requests) if requests else 0.0,
        "rps": round(num("Requests/s"), 1),
        "median_ms": int(num("Median Response Time")),
        "p95_ms": int(num("95%")),
        "max_ms": int(num("Max Response Time")),
    }


def parse_answers(path: Path) -> dict[str, Any]:
    """What the locustfile recorded: answers by status, the first host block, samples."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def real_failures(stats: dict[str, Any], statuses: dict[str, int]) -> tuple[int, float]:
    """Failures that say something about the app's capacity: no answer (timeouts, refused
    connections) and 5xx. A 4xx (a block, a missing page) doesn't. Without a status breakdown,
    Locust's own failure count stands."""
    if not statuses:
        return stats["failures"], stats["error_rate"]
    bad = sum(n for k, n in statuses.items() if not k.isdigit() or int(k) >= 500)
    total = sum(statuses.values())
    return bad, (bad / total) if total else 0.0


def host_block(answers: dict[str, Any]) -> HostBlock | None:
    """The host block, when it decided the test: it stopped the test early, or at least half of
    the answers were blocked. A few 429s in a long run are the app's own limit, not a block."""
    block = answers.get("block")
    if not isinstance(block, dict):
        return None
    total = int(answers.get("total") or 0)
    blocked = int(answers.get("blocked") or 0)
    if not answers.get("stopped_early") and (not total or blocked / total < BLOCKED_SHARE):
        return None
    return HostBlock(
        str(block.get("vendor", "")), str(block.get("kind", "")), str(block["evidence"])
    )


def run_time(users: int, spawn_rate: int, seconds: int) -> int:
    """Locust's -t: the ramp to all visitors plus `seconds` of holding, as the pop-up promises,
    within the 900s cap. Without the ramp, a big, slow ramp never reaches the plan."""
    return min(-(-users // spawn_rate) + seconds, 900)


def reached_users(answers: dict[str, Any], planned: int) -> int:
    """The most visitors that ran at once. The ramp (spawn rate) or an early stop can keep it
    well under the planned number; without a count (an old locustfile) the plan stands."""
    peak = int(answers.get("peak_users") or 0)
    return min(peak, planned) if peak else planned


def blocked_finding(
    app_url: str,
    block: HostBlock,
    answers: dict[str, Any],
    stats: dict[str, Any],
    users: int | None = None,
) -> FindingIn:
    # Every number in the text is a stored evidence value, all from the locustfile's own count
    # (Locust's stats CSV can differ by a request still in flight when it stopped).
    first = int(answers.get("first_blocked_at") or 0)
    before = max(first - 1, 0)
    sent = int(answers.get("stopped_at") or answers.get("total") or stats.get("requests") or 0)
    verb = "rate-limited" if block.kind == "rate_limit" else "blocked"
    reached = reached_users(answers, users) if users else None
    started = (
        f", with {reached} of the planned {users} visitors started"
        if users and reached is not None and reached < users
        else ""
    )
    return FindingIn(
        check_id="load.blocked_by_host",
        category=Category.speed,
        severity=Severity.info,
        title=f"{who(block)} {verb} the load test after {before} requests",
        location=f"{app_url.rstrip('/')}/#load",
        summary=(
            f"After {before} requests from this SecFlash server's one IP address, "
            f"{who(block).lower() if block.vendor == '' else who(block)} started answering with "
            f"{what(block)} instead of the app ({block.evidence}), so SecFlash stopped the test "
            f"after {sent} requests{started}. This means the host's DDoS and bot protection "
            "works, but the app's capacity couldn't be measured: the numbers are the firewall's, "
            "not your app's. The block can last a while, so checks run from this server soon "
            "after may see the block page instead of your app."
        ),
        evidence={
            "block": block.as_dict(),
            "statuses": answers.get("statuses", {}),
            "requests_before_block": before,
            "first_blocked_at": first,
            "requests": sent,
            "stopped_early": bool(answers.get("stopped_early")),
            "users_planned": users,
            "users_reached": reached,
            "samples": answers.get("samples", []),
            "rps": stats.get("rps"),
            "median_ms": stats.get("median_ms"),
            "p95_ms": stats.get("p95_ms"),
        },
        fix=allow_steps(block.vendor),
    )


def load_findings(
    app_url: str, stats: dict[str, Any], users: int, answers: dict[str, Any] | None = None
) -> list[FindingIn]:
    """users is the planned number of visitors; the text uses the number that really ran."""
    answers = answers or {}
    block = host_block(answers)
    if block is not None:
        return [blocked_finding(app_url, block, answers, stats, users)]
    reached = reached_users(answers, users)
    of_planned = f" (of {users} planned)" if reached < users else ""
    statuses: dict[str, int] = answers.get("statuses") or {}
    _bad, rate = real_failures(stats, statuses)
    bad_errors = rate > FAIL_THRESHOLD
    bad_latency = stats["p95_ms"] > P95_THRESHOLD_MS
    if not bad_errors and not bad_latency:
        return []
    parts = []
    if bad_errors:
        parts.append(f"{rate * 100:.0f}% of requests failed")
    if bad_latency:
        parts.append(f"the slowest 5% took over {stats['p95_ms'] / 1000:.1f} s")
    return [
        FindingIn(
            check_id="load.slow_or_errors",
            category=Category.speed,
            severity=Severity.medium,
            title=f"Under {reached} visitors at once, " + " and ".join(parts),
            location=f"{app_url.rstrip('/')}/#load",
            summary=(
                f"With {reached} simulated visitors{of_planned}, the app handled {stats['rps']} "
                "requests a "
                f"second, the median response was {stats['median_ms']} ms and the slowest 5% took "
                f"{stats['p95_ms']} ms. Visitors see this as slowness or errors at busy times."
            ),
            evidence={
                **stats,
                "real_error_rate": round(rate, 4),
                "statuses": statuses,
                "users_planned": users,
                "users_reached": reached,
            },
            fix=(
                "Add caching, a CDN, or more server resources. Run the test against staging while "
                "you tune, so real visitors aren't affected."
            ),
        )
    ]


def run_load_test(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc

    locust = shutil.which("locust")
    if locust is None:
        raise JobSkipped("locust is not installed in the worker")

    # Per-scan options from the New scan pop-up, falling back to the app's saved limits. The
    # hard caps (2000 visitors, 900s) always win, whatever the pop-up sends.
    opts = (ctx.job.payload.get("options") or {}) if ctx.job else {}
    users = max(1, min(int(opts.get("users", app.load_max_users)), 2000))
    seconds = max(10, min(int(opts.get("seconds", app.load_seconds)), 900))
    spawn_rate = max(1, min(int(opts.get("spawn_rate", max(1, users // 10))), users))
    run_seconds = run_time(users, spawn_rate, seconds)
    paths = _paths(app_url, [p.url for p in app.pages])
    inc = parse_patterns(app.scope_include)
    excl = parse_patterns(app.scope_exclude)
    paths = [p for p in paths if in_scope(p, inc, excl)]
    if not paths:
        raise JobSkipped("every path is outside the scan scope")
    guard = HostGuard(list(app.allowed_ports or []))

    work = Path(tempfile.mkdtemp(prefix="secflash-load-"))
    try:
        answers_file = work / "answers.json"
        (work / "locustfile.py").write_text(locustfile(paths, answers_file), encoding="utf-8")
        shutil.copyfile(Path(core.host_block.__file__), work / "host_block.py")
        prefix = work / "out"
        with GuardProxy(guard.allows, list(app.allowed_ports or [])) as proxy:
            env = {
                **os.environ,
                "HTTP_PROXY": proxy.server,
                "HTTPS_PROXY": proxy.server,
                "ALL_PROXY": proxy.server,
                "NO_PROXY": "",
                "PYTHONPATH": str(work),
                **header_env(header_for(app)),
            }
            proc = subprocess.run(  # noqa: S603
                [
                    locust,
                    "-f",
                    str(work / "locustfile.py"),
                    "--headless",
                    "-u",
                    str(users),
                    "-r",
                    str(spawn_rate),
                    "-t",
                    f"{run_seconds}s",
                    "-H",
                    app_url.rstrip("/"),
                    "--csv",
                    str(prefix),
                    "--only-summary",
                    "--loglevel",
                    "WARNING",
                ],  # fmt: skip
                capture_output=True,
                text=True,
                timeout=run_seconds + 90,
                check=False,
                env=env,
                cwd=str(work),
            )
        stats = parse_stats(Path(f"{prefix}_stats.csv"))
        if stats is None:
            raise RuntimeError(
                f"locust produced no stats (exit {proc.returncode}): "
                f"{redact(proc.stderr[-200:], env.get('SF_HDR_VALUE'))}"
            )
        answers = parse_answers(answers_file)
        findings = load_findings(app_url, stats, users, answers)
        block = host_block(answers)
        if block is not None:
            note_block(ctx, block, SOURCE)
        save(
            ctx,
            SOURCE,
            findings,
            {
                # Planned (the pop-up or App settings) vs what really ran: an early stop or a
                # slow ramp keeps both well under the plan.
                "users_planned": users,
                "users_reached": reached_users(answers, users),
                "seconds_planned": seconds,
                "seconds_ran": answers.get("ran_s"),
                "blocked": guard.blocked[:10],
                **stats,
                "statuses": answers.get("statuses", {}),
                "host_block": block.as_dict() if block else None,
                "stopped_early": bool(answers.get("stopped_early")),
                "samples": answers.get("samples", []),
            },
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
