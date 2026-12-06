"""Builds a report: a finished scan written up, shaped by what ran in it. The four groups (Security,
Exposure, Speed, Email and domain) appear only when one of their checks ran; each has its score,
subgroups with SF-coded findings and passed checks, and the outcome of checks that didn't finish
cleanly. Plus the overall score, Fix first (by points), what changed since the previous scan and
what ran, and the built-in summary and next steps every report has (app.services.report_summary).
Re-checks and single-check scans get a compact report. A queued or running scan gets a live
report: built from the checks that have finished, with only the groups none of whose checks are
still to come, and without not-checked groups or changes (the dashboard shows the progress
itself). Shared by the dashboard (app.routes.reports) and Claude (app.mcptools), so both see the
same thing. Open issues are as of
now; is_latest says whether a newer scan exists; owasp counts them per OWASP Top 10 category. The
older fields (scores, checks, fix_first, open, fixed_in_scan) stay for MCP.

Rows carry their GitHub issue's link when the GitHub issues sync opened one. A preview's report has
parent_compare (app.services.preview_compare): what it has that its parent doesn't and back.
Uses: app.models, app.services (summary, report_groups, report_rows, report_runs, report_summary,
github_issues, preview_compare), core.codes,
core.host_facts (facts about the host are a row of their own, never new or fixed), core.scoring,
app.routes.apps (app_out). Used by: app.routes.reports, app.mcptools, app.services.scans (scores
kept on each closed scan).
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Event, Finding, FindingEvent, Job, Scan, SpeedRun
from app.schemas.findings import FindingOut
from app.schemas.scans import ScanOut
from app.services.github_issues import attach_report_links
from app.services.preview_compare import parent_compare
from app.services.report_groups import (
    Ctx,
    build_groups,
    group_scores,
    kept_scores,
    not_checked_groups,
)
from app.services.report_rows import all_rows, host_facts, make_rows, row_out
from app.services.report_runs import classify, run_line
from app.services.report_summary import build_summary
from app.services.summary import app_summary
from core.checks import CHECKS, COMMIT_CODE_LABEL, is_commit_code_scan
from core.codes import GROUPS, OWASP_TITLE, OWASP_TOP10, resolve, row_code
from core.confidence import LEVELS
from core.host_facts import is_issue
from core.scoring import overall_of

SEV_ORDER = {"critical": 0, "medium": 1, "info": 2}
VERSION = "0.9"
KIND_LABEL = {"full": "Full report", "custom": "Custom report", "recheck": "Re-check"}
BY = {"schedule": "Schedule", "commit": "New commit", "deploy": "Deploy"}
ACTOR = {"user": "You", "mcp": "Claude (MCP)"}
# A check kind's results are stored under this source.
RESULT_SOURCE = {"zap_baseline": "zap", "zap_full": "zap"}
# A job that has ended (only these feed the report), and a scan still going (a live report).
FINISHED_JOB = ("done", "failed")
LIVE_SCAN = ("queued", "running", "cancelling")


def report_code(scan_id: int) -> str:
    return f"SF-R-{scan_id:04d}"


def owasp_summary(open_rows: list[Finding]) -> dict[str, Any]:
    """The OWASP Top 10 categories with open issues and how many, counted like the Issues page's
    OWASP filter (one per open finding whose code has that category), in Top 10 order."""
    counts: dict[str, int] = {}
    for f in open_rows:
        code = resolve(f.check_id, f.category)
        for cid in code.owasp if code else ():
            counts[cid] = counts.get(cid, 0) + 1
    return {
        "title": OWASP_TITLE,
        "categories": [
            {"id": c.id, "name": c.name, "url": c.url, "count": counts[c.id]}
            for c in OWASP_TOP10
            if counts.get(c.id)
        ],
    }


def _started_by(db: Session, scan: Scan) -> str:
    if scan.trigger in BY:
        return BY[scan.trigger]
    near = db.scalars(
        select(Event).where(
            Event.app_id == scan.app_id,
            Event.kind == "scan_started",
            Event.at >= scan.created_at - timedelta(seconds=10),
            Event.at <= scan.created_at + timedelta(seconds=10),
        )
    ).first()
    return ACTOR.get(near.actor, "You") if near else "You"


def _previous(db: Session, scan: Scan) -> Scan | None:
    return db.scalars(
        select(Scan)
        .where(
            Scan.app_id == scan.app_id,
            Scan.status == "done",
            Scan.kind != "recheck",
            Scan.id < scan.id,
        )
        .order_by(Scan.id.desc())
        .limit(1)
    ).first()


def _other_groups(db: Session, scan: Scan) -> dict[str, Any] | None:
    """The newest finished report of the app that covered more than one group, for a report that
    ran one group only by design."""
    rows = db.execute(
        select(Scan.id, Scan.finished_at, Scan.summary)
        .where(
            Scan.app_id == scan.app_id,
            Scan.status == "done",
            Scan.kind != "recheck",
            Scan.id != scan.id,
        )
        .order_by(Scan.id.desc())
        .limit(50)
    )
    for scan_id, finished_at, summary in rows:
        groups = ((summary or {}).get("report_scores") or {}).get("groups") or {}
        if len(groups) > 1:
            return {"id": scan_id, "finished_at": finished_at.isoformat() if finished_at else None}
    return None


def _context(db: Session, scan: Scan, app: App) -> tuple[Ctx, list[Job], dict[str, Any]]:
    jobs = list(db.scalars(select(Job).where(Job.scan_id == scan.id).order_by(Job.id)))
    by_source: dict[str, dict[str, Any]] = {}
    for r in db.scalars(
        select(CheckResult).where(CheckResult.scan_id == scan.id).order_by(CheckResult.id)
    ):
        by_source[r.source] = r.data or {}
    host_block = (scan.summary or {}).get("host_blocked")
    open_rows = list(
        db.scalars(select(Finding).where(Finding.app_id == app.id, Finding.status == "open"))
    )
    results: dict[str, dict[str, Any]] = {}
    outcomes = {}
    for job in jobs:
        if job.status not in FINISHED_JOB:
            continue  # still queued or running (a live report), or dropped by a cancel
        data = by_source.get(RESULT_SOURCE.get(job.kind, job.kind))
        if job.kind == "load_test" and data is not None:
            blocked = next((f for f in open_rows if f.check_id == "load.blocked_by_host"), None)
            if blocked is not None:
                data = {**data, "first_blocked_at": blocked.evidence.get("first_blocked_at")}
        if data is not None:
            results[job.kind] = data
        outcomes[job.kind] = classify(job, data, host_block, app.id)
    is_latest = (
        db.scalar(
            select(Scan.id).where(Scan.app_id == app.id, Scan.status == "done", Scan.id > scan.id)
        )
        is None
    )
    stored = (scan.summary or {}).get("report_scores")
    scores = app_summary(db, app, with_uptime=False).get("scores", {})
    ctx = Ctx(
        app=app,
        scan=scan,
        outcomes=outcomes,
        results=results,
        rows=make_rows(open_rows),
        facts=host_facts(open_rows),
        scores=scores,
        runs=list(
            db.scalars(select(SpeedRun).where(SpeedRun.scan_id == scan.id).order_by(SpeedRun.id))
        ),
        start=scan.started_at,
        end=scan.finished_at,
    )
    return ctx, jobs, {"is_latest": is_latest, "stored": stored, "open": open_rows}


def scan_scores(db: Session, scan: Scan, app: App) -> dict[str, Any]:
    """The group scores and overall of one scan (kept on the scan when it closes, so the next
    report can show what changed)."""
    ctx, _, _ = _context(db, scan, app)
    groups = build_groups(ctx, None)
    scores = group_scores(groups)
    return {"groups": scores, "overall": overall_of(scores.values()), **kept_scores(groups)}


def _changes(db: Session, app: App, since: Scan, scan: Scan) -> dict[str, Any]:
    """What was fixed, what is new and what came back between the previous scan and this one, one
    line per kind, with the row key the report jumps to (the row is there while it is open)."""
    lo = since.finished_at or since.created_at
    hi = scan.finished_at or utcnow()

    def kinds(event_kinds: tuple[str, ...]) -> list[dict[str, Any]]:
        ids = select(FindingEvent.finding_id).where(
            FindingEvent.kind.in_(event_kinds), FindingEvent.at > lo, FindingEvent.at <= hi
        )
        found = db.scalars(
            select(Finding)
            .where(Finding.app_id == app.id, Finding.id.in_(ids))
            .order_by(Finding.id)
        )
        out: dict[str, dict[str, Any]] = {}
        for f in found:
            if not is_issue(f.check_id, f.severity):
                continue  # a fact about the host isn't new or fixed (core.host_facts)
            code = row_code(f.check_id, f.category)
            if code is None or code.same_as:
                continue  # a ZAP repeat of one of our checks is that check's line
            key = f"{code.code}:{f.check_id}" if code.catch_all else code.code
            out.setdefault(
                key,
                {
                    "code": code.code,
                    "title": f.title,
                    "finding_id": f.id,
                    "key": key,
                    "open": f.status == "open",
                },
            )
        return list(out.values())

    came_back = kinds(("came_back",))
    back = {c["key"] for c in came_back}
    return {
        "since_scan_id": since.id,
        "since": lo.isoformat(),
        "fixed": kinds(("fixed",)),
        "new": [c for c in kinds(("first_seen",)) if c["key"] not in back],
        "came_back": came_back,
    }


def _host_block(scan: Scan) -> dict[str, Any] | None:
    hb = (scan.summary or {}).get("host_blocked")
    if not isinstance(hb, dict) or not hb.get("evidence"):
        return None
    check = str(hb.get("check", ""))
    return {
        **hb,
        "check_label": CHECKS[check].label if check in CHECKS else check,
        "docs": "/docs/host-firewall-blocks",
    }


def build_report(db: Session, scan: Scan, app: App) -> dict[str, Any]:
    from app.routes.apps import app_out  # the route module owns the AppOut builder

    ctx, jobs, extra = _context(db, scan, app)
    open_rows: list[Finding] = extra["open"]
    open_rows.sort(
        key=lambda f: (SEV_ORDER.get(f.severity, 9), -(f.confidence or 0), f.category, f.title)
    )
    prev = _previous(db, scan)
    prev_scores = ((prev.summary or {}).get("report_scores") or {}) if prev else {}
    groups = build_groups(ctx, prev_scores.get("groups"))
    live = scan.status in LIVE_SCAN
    if live:
        # A group shows once every one of its checks in this scan has finished.
        pending = {j.kind for j in jobs if j.status in ("queued", "running")}
        groups = [g for g in groups if not _waits_on(g["key"], pending)]
    finished = [j for j in jobs if j.status in FINISHED_JOB]
    stored = extra["stored"]
    if stored and not extra["is_latest"]:
        # An older report shows the scores it had when its scan closed.
        # What each rested on is the figure kept then; a report from before that has none.
        for g in groups:
            g["score"] = stored.get("groups", {}).get(g["key"], g["score"])
            g["basis"] = (stored.get("basis") or {}).get(g["key"])
            g["no_score"] = (stored.get("no_score") or {}).get(g["key"])
            before = (prev_scores.get("groups") or {}).get(g["key"])
            ok = isinstance(g["score"], int) and isinstance(before, int)
            g["delta"] = g["score"] - before if ok else None
    scores_now = group_scores(groups)
    overall = overall_of(scores_now.values())
    prev_overall = prev_scores.get("overall")

    rows: dict[str, dict[str, Any]] = {}
    for g in groups:
        subs = [s for d in g.get("devices", []) for s in d["subgroups"]]
        subs += g.get("subgroups", []) + g.get("shared", [])
        for s in subs:
            for r in s["rows"]:
                rows.setdefault(r["key"], r)
    severity = {k: sum(1 for r in rows.values() if r["severity"] == k) for k in SEV_ORDER}
    # Per severity, how many rows are at each confidence level ("12 medium: 3 proven, 6 strong").
    by_confidence: dict[str, dict[str, int]] = {k: {} for k in SEV_ORDER}
    for r in rows.values():
        if r["severity"] in by_confidence:
            level = by_confidence[r["severity"]]
            level[r["confidence"]] = level.get(r["confidence"], 0) + 1
    fix_first = sorted(
        (r for r in rows.values() if r["severity"] != "info"),
        key=lambda r: (
            SEV_ORDER[r["severity"]],
            -LEVELS.get(r["confidence"], 0),
            -r["points"],
            r["code"],
        ),
    )[:3]

    names = {app.id: app.name}

    def out(f: Finding) -> dict[str, Any]:
        o = FindingOut.model_validate(f)
        o.app_name = names[app.id]
        return o.model_dump(mode="json")

    fixed_rows: list[Finding] = []
    if scan.started_at and scan.finished_at:
        fixed_ids = select(FindingEvent.finding_id).where(
            FindingEvent.kind == "fixed",
            FindingEvent.at >= scan.started_at,
            FindingEvent.at <= scan.finished_at,
        )
        fixed_rows = list(
            db.scalars(
                select(Finding)
                .where(Finding.app_id == app.id, Finding.id.in_(fixed_ids))
                .order_by(Finding.id)
            )
        )

    kinds = [j.kind for j in jobs]
    commit_code = is_commit_code_scan(scan.trigger, kinds)
    # Compact: a re-check, or one check that covers one subgroup (a speed-only scan still gets its
    # group with devices and subgroups, just without tabs).
    covers = [s for g in GROUPS for s in g.subgroups if kinds and kinds[0] in s.sources]
    compact = scan.kind == "recheck" or (len(set(kinds)) == 1 and len(covers) <= 1)
    title = "Report"
    compact_rows: list[dict[str, Any]] = []
    if scan.kind == "recheck":
        fid = (scan.summary or {}).get("finding_id")
        f = db.get(Finding, fid) if isinstance(fid, int) else None
        if f is not None:
            title = "Re-check: fixed" if f.status == "fixed" else "Re-check: still open"
            compact_rows = [row_out(r, scan.started_at, scan.finished_at) for r in make_rows([f])]
        else:
            title = "Re-check"
    elif compact:
        label = CHECKS[kinds[0]].label if kinds and kinds[0] in CHECKS else "one check"
        title = f"Single check: {label}"
        compact_rows = list(rows.values())
    if commit_code:
        title = COMMIT_CODE_LABEL

    duration = (
        round((scan.finished_at - scan.started_at).total_seconds())
        if scan.finished_at and scan.started_at
        else None
    )
    scan_out = ScanOut.model_validate(scan)
    scan_out.app_name = app.name
    result: dict[str, Any] = {
        # Older fields, kept for MCP and the export.
        "scan": scan_out.model_dump(mode="json"),
        "app": app_out(db, app).model_dump(mode="json"),
        "scores": ctx.scores,
        "checks": (scan.summary or {}).get("checks", {}),
        "fix_first": fix_first,
        "open": [out(f) for f in open_rows],
        "fixed_in_scan": [out(f) for f in fixed_rows],
        # Open issues per OWASP Top 10 category (the report's OWASP line, the exports).
        "owasp": owasp_summary(open_rows),
        "is_latest": extra["is_latest"],
        # The report page.
        "report": {
            "id": report_code(scan.id),
            "title": title,
            "mode": "compact" if compact else "full",
            "kind_label": COMMIT_CODE_LABEL
            if commit_code
            else KIND_LABEL.get(scan.kind)
            or (CHECKS[scan.kind].label if scan.kind in CHECKS else scan.kind),
            # A code scan a commit started: the other groups weren't part of this run. With the
            # newest report that had them, when there is one.
            "commit_code_scan": commit_code,
            "other_groups": _other_groups(db, scan) if commit_code else None,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "duration_s": duration,
            "checks_count": len(set(kinds)),
            "started_by": _started_by(db, scan),
            "attack": any(k in CHECKS and CHECKS[k].attack for k in kinds),
            "generated_at": utcnow().isoformat(),
            "version": VERSION,
        },
        "previous": {
            "id": prev.id,
            "finished_at": (prev.finished_at or prev.created_at).isoformat(),
            "overall": prev_overall,
        }
        if prev
        else None,
        "overall": {
            "score": overall,
            "delta": overall - prev_overall
            if isinstance(overall, int) and isinstance(prev_overall, int)
            else None,
            "groups_counted": sum(1 for v in scores_now.values() if v is not None),
            "groups_total": len(GROUPS),
        },
        "severity": severity,
        "severity_confidence": by_confidence,
        "host_block": _host_block(scan),
        "groups": groups,
        "not_checked": [] if live else not_checked_groups(ctx, groups),
        "compact_rows": compact_rows,
        "changes": _changes(db, app, prev, scan) if prev and not live else None,
        # A preview's report: what it has that its parent app doesn't, and the other way round.
        "parent_compare": None if live else parent_compare(db, app),
        "ran": [
            run_line(j, ctx.outcomes[j.kind], ctx.results.get(j.kind))
            for j in _last_per_kind(finished)
        ],
        "codes_help": [
            {
                "name": g.name,
                "code": g.code,
                "subgroups": [{"number": s.number, "name": s.name} for s in g.subgroups],
            }
            for g in GROUPS
        ],
    }
    # "GitHub #123" on rows whose finding has a GitHub issue (App settings → GitHub issues).
    attach_report_links(db, all_rows(result))
    # The built-in summary every report has, written from the data above.
    result["summary"] = build_summary(result)
    return result


def _waits_on(group_key: str, pending: set[str]) -> bool:
    """Whether a check still to come in this scan feeds this group."""
    g = next(g for g in GROUPS if g.key == group_key)
    return any(src in pending for s in g.subgroups for src in s.sources)


def _last_per_kind(jobs: list[Job]) -> list[Job]:
    seen: dict[str, Job] = {}
    for j in jobs:
        seen[j.kind] = j
    return list(seen.values())
