"""MCP tools for scans: get_scans reads the scan list (also queued and running ones), one scan's
progress (with the report's built-in summary and next steps, or a progress line while it runs;
once it ended also its scores, report link and the issues it found new or that came back, and for
a preview what it has that its parent app doesn't, which the CI command line uses to fail a
build), a finished scan's report, or that report exported as JSON, CSV or Markdown, or two
finished reports of one app compared (compare_to, app.services.report_compare); run_scan
starts an app's look-only checks, or a preview's (preview_url: made at once when its host matches
one of the app's preview patterns, else pending until the owner approves it), or re-checks given
issues. Attack-style checks (ZAP full scan, load test, API testing, known-exploited holes) are
never offered here, neither as a check nor as a re-check, previews included (they have their
own danger-zone tool, app.mcptools.danger). Scans started here
carry trigger "mcp", are capped per token per hour and are logged in Activity. A repo-only app
(no website address) runs the code scan only, which is also its default.

Uses: app.mcptools (common, export), app.models, app.services (reports, scans, events,
projects, mcp_tokens, previews, preview_compare, report_compare, queue_eta, app_kind), core
(checks, config, targets).
Used by: app.mcp_server.
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.mcptools.common import READ, SCAN, caller, finding_brief, get_app, hourly_limit, run_db
from app.mcptools.export import Format, export
from app.models import App, Finding, FindingEvent, Job, Scan
from app.services.app_kind import file_label
from app.services.events import log_event
from app.services.mcp_tokens import ADDS_PER_HOUR, SCANS_PER_HOUR, count_mcp_events
from app.services.preview_compare import parent_compare
from app.services.previews import PreviewRefused, make_preview
from app.services.projects import in_project
from app.services.queue_eta import QueueSpot, queue_spots
from app.services.report_compare import CompareRefused, compare_reports
from app.services.reports import build_report
from app.services.scans import ScanRefused, create_recheck, create_scan
from core.checks import (
    CHECKS,
    COMMIT_CODE_LABEL,
    DASHBOARD_ONLY,
    UPLOAD_ONLY,
    attack_kinds,
    is_commit_code_scan,
)
from core.config import get_settings
from core.targets import TargetBlocked, normalize_app_url

# Checks a client may start. js_checks and re_static run by themselves after page_visit;
# attack-style checks (ZAP full, load test, API testing, kev_check) are never offered by run_scan.
SCAN_CHECKS = [
    k
    for k in CHECKS
    if k not in ("js_checks", "re_static")
    and k not in attack_kinds()
    and k not in DASHBOARD_ONLY
    and k not in UPLOAD_ONLY  # files are uploaded in the dashboard only; nothing over MCP
]
DEFAULT_CHECKS = ["headers", "tls", "email_dns"]
# A scan that has ended, and how many of its new issues one-scan answers list in full.
ENDED = ("done", "failed", "cancelled")
NEW_LISTED = 100
SEVERITIES = ("critical", "medium", "info")
ScanStatus = Annotated[
    Literal["queued", "running", "done", "failed"] | None,
    Field(description="Only scans in this state; done = the finished reports."),
]


def _scan_row(
    s: Scan, names: dict[int, str], spots: dict[int, QueueSpot] | None = None
) -> dict[str, Any]:
    out = {
        "scan_id": s.id,
        "app_id": s.app_id,
        "app_name": names.get(s.app_id, ""),
        "kind": s.kind,
        "trigger": s.trigger,
        "status": s.status,
        "progress": s.progress,
        "created_at": s.created_at.isoformat(),
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
    }
    if is_commit_code_scan(s.trigger, (s.summary or {}).get("kinds")):
        # One group by design: a commit starts only the code scan.
        out["commit_code_scan"] = True
        out["label"] = COMMIT_CODE_LABEL
        out["note"] = "Ran only the code scan; the other groups weren't part of this run."
    spot = (spots or {}).get(s.id)
    if spot is not None:
        out["queue_position"] = spot.position
        out["eta_seconds"] = spot.eta_seconds
    if s.status == "done":
        out["checks"] = (s.summary or {}).get("checks", {})
    return out


def _ended_extra(db: Session, s: Scan) -> dict[str, Any]:
    """What an ended scan adds to its one-scan answer: its group scores, the report's link and
    the issues still open that it saw for the first time or that came back during it (most severe
    first, then most confident), so a CI run can fail on what is new without reading the whole
    report."""
    lo = s.started_at or s.created_at
    hi = s.finished_at or lo
    ids = select(FindingEvent.finding_id).where(
        FindingEvent.kind.in_(("first_seen", "came_back")),
        FindingEvent.at >= lo,
        FindingEvent.at <= hi,
    )
    new = list(
        db.scalars(
            select(Finding)
            .where(Finding.app_id == s.app_id, Finding.status == "open", Finding.id.in_(ids))
            .order_by(Finding.id)
        )
    )
    new.sort(
        key=lambda f: (
            SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
            -(f.confidence or 0),
        )
    )
    summary = s.summary or {}
    base = get_settings().secflash_base_url.rstrip("/")
    out = {
        "scores": summary.get("report_scores"),
        "failed_checks": summary.get("failed_checks", []),
        "report_url": f"{base}/reports/{s.id}",
        "new_issue_counts": {k: sum(1 for f in new if f.severity == k) for k in SEVERITIES},
        "new_issues": [finding_brief(f) for f in new[:NEW_LISTED]],
    }
    app = db.get(App, s.app_id)
    compare = parent_compare(db, app) if app is not None else None
    if compare is not None:
        # A preview: what it has that its parent app doesn't (a CI run fails on these).
        out["parent_compare"] = compare
    return out


def _finished(db: Session, scan_id: int | None, app_id: int | None) -> tuple[Scan, App]:
    """The finished scan a report is asked for: scan_id, or the newest of app_id."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None or (app_id is not None and scan.app_id != app_id):
            raise ToolError(f"No scan with id {scan_id}.")
        if scan.status != "done":
            raise ToolError(
                f"Scan {scan_id} is {scan.status}, so it has no report yet. "
                f"Follow it with get_scans(scan_id={scan_id})."
            )
        return scan, get_app(db, scan.app_id)
    if app_id is None:
        raise ToolError("Give scan_id, or app_id for its newest report.")
    app = get_app(db, app_id)
    newest = db.scalar(
        select(Scan)
        .where(Scan.app_id == app.id, Scan.status == "done")
        .order_by(Scan.id.desc())
        .limit(1)
    )
    if newest is None:
        raise ToolError("This app has no finished scan yet. Start one with run_scan.")
    return newest, app


def _summary(db: Session, scan: Scan) -> dict[str, Any]:
    """The report's built-in summary (app.services.report_summary)."""
    built = build_report(db, scan, get_app(db, scan.app_id))
    s = built["summary"]
    out: dict[str, Any] = {
        "summary": s["summary"],
        "summary_source": s["source"],
        "next_steps": [
            {k: step[k] for k in ("code", "title", "severity", "group_name", "finding_ids")}
            | ({"kev": True} if step["kev"] else {})
            | ({"came_back": True} if step["came_back"] else {})
            for step in s["next_steps"]
        ],
        "not_checked": s["not_checked"],
    }
    return out


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Get scans",
        description="Scans and their reports. No scan_id: the scans newest first, also queued "
        "and running ones, filtered by app, project and status (status done = the finished "
        "reports); a queued one also has queue_position (1 = next) and eta_seconds, a rough "
        "wait until it is done from recent runs of the same checks (null when there is no "
        "history); a scan with commit_code_scan true was started by a commit and ran only "
        "the code scan, so its report has one group by design (label and note say so). "
        "scan_id: that scan's status, progress, each check's state, and the report's "
        "built-in summary (plain sentences written from the data, no AI model), next_steps (the "
        "issues to fix first, in order, with their SF codes) and not_checked; once it ended "
        "also its group scores "
        "(scores.basis: how many of each group's checks looked, of those in the scan; "
        "scores.no_score: why a group has no score, when the checks that carry it couldn't run), "
        "report_url, and new_issues (open issues it found for the first time or that came back, "
        "most severe first, at most 100) with new_issue_counts per severity; for a preview "
        "also parent_compare: new_vs_parent (open issues the preview has that its parent app "
        "doesn't, matched by check and path) with new_vs_parent_counts per severity, and "
        "only_on_parent. report=true: the "
        "report of scan_id, or of app_id's newest finished scan (summary, scores, Fix first, "
        "every open issue with its fix, what the scan fixed). format json, csv or markdown: that "
        "report as text to save or paste, with print_url, the dashboard page that saves it as "
        "PDF. compare_to (with scan_id): another finished scan of the same app; returns the two "
        "compared, the older as before: scores per group, issues new, fixed, came_back, "
        "still_open and ignored, with those marked expected (each issue's state at the end of "
        "each scan), speed per page and "
        "device both measured, and checks that ran in only one (their issues not compared). "
        "The dashboard calls each scan a report: /reports/<scan_id>, filling in live while it "
        "runs; the compare page is /reports/<scan_id>/compare/<compare_to>.",
        annotations=READ,
    )
    async def get_scans(
        scan_id: Annotated[int | None, Field(description="One scan.")] = None,
        app_id: Annotated[int | None, Field(description="Only this app's scans.")] = None,
        project_id: Annotated[int | None, Field(description="Only this project's scans.")] = None,
        status: ScanStatus = None,
        limit: Annotated[int, Field(description="How many scans to list, 1 to 100.")] = 20,
        report: Annotated[bool, Field(description="Return the finished scan's report.")] = False,
        format: Annotated[
            Format | None, Field(description="Export the report as text in this format.")
        ] = None,
        compare_to: Annotated[
            int | None,
            Field(description="Compare scan_id with this other finished scan of the same app."),
        ] = None,
    ) -> dict[str, Any]:
        def q(db: Session) -> dict[str, Any]:
            if compare_to is not None:
                if scan_id is None:
                    raise ToolError("compare_to needs scan_id: the scan to compare it with.")
                try:
                    return compare_reports(db, scan_id, compare_to)
                except CompareRefused as exc:
                    raise ToolError(str(exc)) from exc
            if report or format is not None:
                scan, app = _finished(db, scan_id, app_id)
                built = build_report(db, scan, app)
                return export(built, file_label(app), scan.id, format) if format else built
            names = {i: n for i, n in db.execute(select(App.id, App.name)).all()}
            if scan_id is not None:
                one = db.get(Scan, scan_id)
                if one is None:
                    raise ToolError(f"No scan with id {scan_id}.")
                jobs = db.scalars(select(Job).where(Job.scan_id == one.id).order_by(Job.id))
                return {
                    **_scan_row(one, names, queue_spots(db, [one])),
                    "jobs": [{"check": j.kind, "status": j.status} for j in jobs],
                    **_summary(db, one),
                    **(_ended_extra(db, one) if one.status in ENDED else {}),
                }
            stmt = select(Scan).order_by(Scan.id.desc()).limit(max(1, min(limit, 100)))
            if app_id is not None:
                stmt = stmt.where(Scan.app_id == app_id)
            if project_id is not None:
                stmt = stmt.where(in_project(Scan.app_id, project_id))
            if status:
                stmt = stmt.where(Scan.status == status)
            rows = list(db.scalars(stmt))
            spots = queue_spots(db, rows)
            return {"scans": [_scan_row(s, names, spots) for s in rows]}

        return await run_db(q)

    @mcp.tool(
        title="Run scan",
        description="Start a scan of one app (app_id, with checks: any of "
        + ", ".join(SCAN_CHECKS)
        + "; default headers, tls, email_dns, or code_scan for a repo-only app, one with no "
        "website address, where it is the only check), or re-check issues after a fix (issue_ids: "
        "each runs only the check that found it). Every check only looks; nothing is changed, "
        "and attack-style checks never start here. Pending apps wait for the owner's "
        f"approval. At most {SCANS_PER_HOUR} scans an hour per token (each re-check counts). "
        "Follow with get_scans(scan_id=...), then get_issues. The owner sees it as a report at "
        "/reports/<scan_id> in the dashboard. preview_url (with app_id): scan a preview of that "
        "app (a staging or PR preview address) instead. When its host matches one of the app's "
        "preview patterns (get_apps), SecFlash makes the preview, or reuses one at the same "
        "address, copies the app's settings and scans it; get_scans then compares its issues "
        "with the app's (parent_compare). Any other address makes a pending preview that waits "
        "for the owner's approval, and nothing is scanned.",
        annotations=SCAN,
    )
    async def run_scan(
        app_id: Annotated[int | None, Field(description="The app to scan.")] = None,
        checks: Annotated[
            list[str] | None, Field(description="Which checks (with app_id).")
        ] = None,
        issue_ids: Annotated[
            list[int] | None,
            Field(max_length=SCANS_PER_HOUR * 4, description="Issues to re-check instead."),
        ] = None,
        preview_url: Annotated[
            str | None,
            Field(
                description="Scan a preview of app_id at this address instead (a staging or PR "
                "preview, e.g. https://pr-12-myapp.vercel.app)."
            ),
        ] = None,
    ) -> dict[str, Any]:
        token_id, name = caller()
        if (app_id is None) == (not issue_ids):
            raise ToolError("Give app_id (a scan) or issue_ids (re-checks), not both.")
        if preview_url is not None and app_id is None:
            raise ToolError("preview_url needs app_id: the app the preview is a copy of.")
        if issue_ids:
            if checks:
                raise ToolError("A re-check runs the check that found the issue; leave out checks.")
            ids = list(dict.fromkeys(issue_ids))
            return await run_db(lambda db: _rechecks(db, ids, token_id, name))
        unknown = [c for c in checks or [] if c not in SCAN_CHECKS]
        if unknown:
            raise ToolError(f"Unknown checks {unknown}. Pick from {SCAN_CHECKS}.")

        def q(db: Session) -> dict[str, Any]:
            app = get_app(db, app_id or 0)
            picked = checks or (DEFAULT_CHECKS if app.url else ["code_scan"])
            hourly_limit(db, token_id, "scan_started", SCANS_PER_HOUR, "started scans")
            preview: dict[str, Any] = {}
            if preview_url is not None:
                app, preview = _preview(db, app, preview_url, token_id, name)
                if app.status == "pending":
                    return preview
            try:
                # Trigger "mcp" marks who started it; an app's first scan stays quiet all the
                # same (app.services.alerts.is_first_scan).
                scan = create_scan(db, app, trigger="mcp", kinds=list(picked))
            except ScanRefused as exc:
                raise ToolError(f"Can't scan {app.name}: {exc}.") from exc
            log_event(
                db,
                "scan_started",
                f"Scan of {app.name} started over MCP ({name})",
                app_id=app.id,
                actor="mcp",
                data={"token_id": token_id, "checks": list(picked)},
            )
            return {
                "scan_id": scan.id,
                "status": scan.status,
                "checks": list(picked),
                **preview,
            }

        return await run_db(q)


def _preview(
    db: Session, parent: App, url: str, token_id: int, name: str
) -> tuple[App, dict[str, Any]]:
    """The preview of `parent` at `url` for run_scan: made (or reused) at once when its host
    matches one of the parent's preview patterns (the owner's approval in advance); otherwise it
    is made pending, like any app added over MCP, and nothing scans it until it is approved."""
    origin = _origin_or_none(url)
    # Never "App.url == None": that is IS NULL in SQL and would match a repo-only app.
    reusable = db.scalar(select(App).where(App.url == origin)) if origin else None
    if reusable is None or reusable.parent_id != parent.id:
        hourly_limit(db, token_id, "app_added", ADDS_PER_HOUR, "added apps")
    try:
        made = make_preview(
            db, parent, url, via="mcp", by=f" over MCP ({name})", data={"token_id": token_id}
        )
    except PreviewRefused as exc:
        raise ToolError(f"Can't make a preview of {parent.name}: {exc}.") from exc
    app = made.app
    out: dict[str, Any] = {
        "preview_app_id": app.id,
        "parent_app_id": parent.id,
        "preview_status": app.status,
        "expires_at": app.expires_at.isoformat() if app.expires_at else None,
        "reused": not made.created,
    }
    if app.status == "pending":
        out["status"] = "pending"
        out["note"] = (
            f"{app.url} doesn't match a preview pattern of {parent.name}, so the preview waits "
            "for the owner's approval in SecFlash and nothing was scanned. The owner can approve "
            "it, or add a pattern in App settings → Previews so the next one starts at once."
        )
    return app, out


def _origin_or_none(url: str) -> str | None:
    try:
        return normalize_app_url(url)[0]
    except TargetBlocked:
        return None


def _rechecks(db: Session, ids: list[int], token_id: int, name: str) -> dict[str, Any]:
    """Re-check each issue (one scan each) while the hourly limit allows; say why any wasn't."""
    hourly_limit(db, token_id, "scan_started", SCANS_PER_HOUR, "started scans")
    left = SCANS_PER_HOUR - count_mcp_events(db, token_id, "scan_started")
    started: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for issue_id in ids:
        f = db.get(Finding, issue_id)
        if f is None:
            refused.append({"issue_id": issue_id, "reason": f"No issue with id {issue_id}."})
            continue
        if left <= 0:
            refused.append(
                {
                    "issue_id": f.id,
                    "reason": f"The limit of {SCANS_PER_HOUR} scans an hour is reached; "
                    "re-check it later.",
                }
            )
            continue
        try:
            scan = create_recheck(db, f, allow_attack=False, trigger="mcp")
        except ScanRefused as exc:
            refused.append({"issue_id": f.id, "reason": str(exc)})
            continue
        left -= 1
        log_event(
            db,
            "scan_started",
            f"Re-check of {f.title} started over MCP ({name})",
            app_id=f.app_id,
            actor="mcp",
            data={"token_id": token_id, "finding_id": f.id},
        )
        started.append({"issue_id": f.id, "scan_id": scan.id, "status": scan.status})
    if not started:
        raise ToolError(" ".join(dict.fromkeys(r["reason"] for r in refused)))
    return {"rechecks": started, "refused": refused}
