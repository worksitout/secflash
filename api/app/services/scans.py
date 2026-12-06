"""Creates scans and their jobs, retries, cancels and deletes them, and closes a scan when its last
job ends.

Cancelling drops the queued jobs at once; a running job is stopped by its worker (worker.cancel
watches for the scan's "cancelling" status and stops ZAP, Chromium and the tools), and the scan
ends "cancelled" with what had finished kept. These functions only change the database, so the
dashboard and an MCP tool can share them (retry_scan(allow_attack=False) refuses attack-style
checks, as everything over MCP must but the danger-zone tool, create_scan(mcp_danger_attack)).
A scan remembers who started it (app.services.actor), so a member can cancel and retry their own.
A repo-only app (no website address) runs the code scan only; other checks are refused here.
A check of an uploaded file (trigger "upload", app.services.uploads) carries its upload in the
job; without one the file is gone, so the check is refused, and the file goes when the scan ends.
Uses: worker.queue (enqueue), core.checks, core.zap_options, core.speed_pages, core.uptime,
app.models, app.services (actor, app_gate, app_kind, limits, test_accounts, events, alerts,
mcp_danger, reports, uploads, github_issues: queued once a scan closes).
Used by: app.routes.scans, app.routes.apps, app.routes.issues (re-check), worker.main,
worker.scheduling, worker.housekeeping.
"""

from collections.abc import Callable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Event, Finding, Job, Scan
from app.services import app_gate, limits, test_accounts, uploads
from app.services.actor import actor_id
from app.services.alerts import check_score_drop
from app.services.app_kind import NO_ADDRESS
from app.services.events import log_event
from app.services.mcp_danger import attack_refusal
from core import speed_pages, zap_options
from core.checks import (
    AFTER_VISIT,
    CHECKS,
    DASHBOARD_ONLY,
    NO_RECHECK,
    PERSON_TRIGGERS,
    RECHECK_VIA,
    UPLOAD_ONLY,
    attack_kinds,
    code_kinds,
    full_scan_kinds,
    zap_needs_active,
)
from core.uptime import check_every
from worker.queue import enqueue

ZAP_MODES = {"zap_baseline": "baseline", "zap_full": "full"}
# Issues of the site content watch (worker.jobs.site_watch.findings.SOURCE): it looks again on
# its own timer, so they have no re-check.
SITE_WATCH_SOURCE = "site_watch"
# A scan still going: queued, running, or stopping after a cancel.
LIVE = ("queued", "running", "cancelling")
FINISHED = ("done", "failed", "cancelled")


class ScanRefused(Exception):
    """Why a scan can't start. `status` is the HTTP status a route answers with: 400, or the
    status of the plan limit that refused it (app.services.limits)."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def repo_only_kinds(kinds: list[str], *, picked: bool) -> list[str]:
    """The checks a repo-only app (no website address) can run: the code scan only. A full scan
    quietly drops the rest; checks picked by name are refused, so nothing waits in the queue for
    an address that isn't there."""
    web = [k for k in kinds if k not in code_kinds()]
    if web and picked:
        labels = ", ".join(CHECKS[k].label if k in CHECKS else k for k in web)
        raise ScanRefused(f"{NO_ADDRESS} Only the code scan runs on it, not: {labels}")
    kinds = [k for k in kinds if k in code_kinds()]
    if not kinds:
        raise ScanRefused(f"{NO_ADDRESS} Link a GitHub repo in App settings to scan its code")
    return kinds


def _needs_upload(app: App, kinds: list[str], *, full: bool) -> list[str]:
    """Without a file in hand: a check that reads an uploaded file can't run (the file was
    deleted when its last scan ended), and code_scan needs a repo to pull from. A full scan
    quietly leaves them out; picked by name they are refused in plain words."""
    blocked = [k for k in kinds if k in UPLOAD_ONLY or (k == "code_scan" and not app.repo)]
    if not blocked:
        return kinds
    if full:
        return [k for k in kinds if k not in blocked]
    if "code_scan" in blocked and not app.upload_kind:
        raise ScanRefused("connect a GitHub repo in App settings first")
    raise ScanRefused(uploads.NEEDS_FILE)


def create_scan(
    db: Session,
    app: App,
    kind: str = "full",
    *,
    trigger: str = "manual",
    payload: dict[str, object] | None = None,
    kinds: list[str] | None = None,
    options: dict[str, dict[str, object]] | None = None,
    mcp_danger_attack: bool = False,
) -> Scan:
    """Queue a scan: "full", one check kind, or the chosen `kinds` (the New scan pop-up).

    Pending or paused apps are refused: nothing scans them (app.services.app_gate). The plan's
    limits are asked too
    (app.services.limits): attack-style checks at all, and reports a day.
    Attack-style checks start only for a person in the dashboard, or with mcp_danger_attack
    (the MCP tool of a token whose danger-zone switch an admin turned on, app.mcptools.danger)
    on an app a person approved in the dashboard (app.services.mcp_danger.attack_refusal).
    """
    closed = app_gate.refusal(db, app)
    if closed:
        raise ScanRefused(closed)
    summary: dict[str, object] = {}
    explicit = True
    if kinds is not None:
        kinds = list(dict.fromkeys(kinds))  # keep order, drop repeats
        if not kinds:
            raise ScanRefused("pick at least one check")
        kind = "full" if set(kinds) == set(full_scan_kinds()) else "custom"
        summary["kinds"] = kinds
    else:
        explicit = False
        kinds = full_scan_kinds() if kind == "full" else [kind]
    uploaded = trigger == "upload" and bool((payload or {}).get("upload_id"))
    if not uploaded:
        if not app.url and not app.repo and app.upload_kind:
            raise ScanRefused(uploads.NEEDS_FILE)  # nothing else to read on this app
        kinds = _needs_upload(app, kinds, full=kind == "full")
    if not app.url:
        kinds = repo_only_kinds(kinds, picked=explicit or kind != "full")
    kinds = _with_logged_in_visit(db, app, kinds, full=kind == "full", trigger=trigger)
    for k in kinds:
        if k not in CHECKS:
            raise ScanRefused(f"unknown check {k}")
    attacks = [CHECKS[k].label for k in kinds if CHECKS[k].attack]
    if attacks:
        _ask_plan(limits.check_attack_checks, db)
    if attacks and mcp_danger_attack and trigger == "mcp":
        # The danger zone: the token's switch was checked by the
        # tool; the app's standing is checked here, whatever the caller did.
        unfit = attack_refusal(db, app)
        if unfit:
            raise ScanRefused(f"{', '.join(attacks)} can't start on this app over MCP: {unfit}")
    elif attacks and trigger not in PERSON_TRIGGERS:
        # The last stop whatever the caller checked: only a person starts these.
        raise ScanRefused(
            f"{', '.join(attacks)} is attack-style; start it from the SecFlash dashboard"
        )
    if options and "speed" in kinds and options.get("speed") is not None and app.url:
        # The page list from the New scan pop-up: only pages on this app and inside its scope.
        try:
            speed = speed_pages.check_options(
                options["speed"], app.url, app.scope_include, app.scope_exclude
            )
        except ValueError as exc:
            raise ScanRefused(str(exc)) from exc
        options = {**options, "speed": speed}
    if options:
        # Kept so Retry can run the same checks the same way.
        summary["options"] = {k: v for k, v in options.items() if k in kinds}
    _ask_plan(limits.count_report, db)  # last, so only a report that really starts is counted
    scan = Scan(
        app_id=app.id,
        kind=kind,
        trigger=trigger,
        status="queued",
        summary=summary,
        started_by=actor_id(db),  # the person (or their MCP token); None for the worker
    )
    db.add(scan)
    db.flush()
    deferred = [k for k in kinds if k in AFTER_VISIT] if "page_visit" in kinds else []
    for k in kinds:
        if k in deferred:
            continue  # page_visit queues it when it finishes
        job_payload: dict[str, object] = {"app_id": app.id, **(payload or {})}
        if k in ZAP_MODES:
            # Checked here, not only in the worker: unknown values become the defaults and
            # numbers stay in safe bounds before anything is queued.
            job_payload["options"] = zap_options.normalize((options or {}).get(k), ZAP_MODES[k])
        elif options and k in options:
            job_payload["options"] = options[k]
        if k == "page_visit" and deferred:
            job_payload["then"] = deferred
        # An uploaded file is deleted when its job ends, so that job gets one try.
        tries = 1 if uploaded else 2
        enqueue(db, k, job_payload, scan_id=scan.id, heavy=CHECKS[k].heavy, max_attempts=tries)
    db.flush()
    return scan


def _with_logged_in_visit(
    db: Session, app: App, kinds: list[str], *, full: bool, trigger: str
) -> list[str]:
    """The logged-in visit (core.checks.DASHBOARD_ONLY) signs in with the app's two test accounts:
    a full report adds it once both are set, picking it without them is refused, and nothing
    started over MCP ever runs it."""
    picked = [k for k in kinds if k in DASHBOARD_ONLY]
    if trigger == "mcp":
        if picked:
            label = CHECKS[picked[0]].label
            raise ScanRefused(f"{label} signs in with test accounts; start it from the dashboard")
        return kinds
    if not app.url:
        return kinds
    ready = test_accounts.both_ready(db, app.id)
    if picked and not ready:
        raise ScanRefused(test_accounts.NOT_SET.rstrip("."))
    if full and ready and not picked:
        return [*kinds, *sorted(DASHBOARD_ONLY)]
    return kinds


def _ask_plan(check: Callable[[Session], None], db: Session) -> None:
    """A plan limit's no, as the refusal every caller of create_scan already handles."""
    try:
        check(db)
    except limits.LimitReached as exc:
        # No full stop: callers put a refusal inside their own sentence.
        raise ScanRefused(str(exc).rstrip("."), exc.status) from exc


def recheck_kind(finding: Finding) -> str:
    """The check kind that re-checks this finding. ZAP findings share the source "zap" for both
    modes; a passive finding is re-checked by the look-only baseline, an active one by the full
    run (core.checks.zap_needs_active)."""
    if finding.source == "zap":
        return "zap_full" if zap_needs_active(finding.evidence) else "zap_baseline"
    return RECHECK_VIA.get(finding.source, finding.source)


def create_recheck(
    db: Session, finding: Finding, *, allow_attack: bool = True, trigger: str = "recheck"
) -> Scan:
    """Queue a re-check of one finding. allow_attack=False (MCP) refuses attack-style checks;
    MCP passes trigger "mcp" so the Scans list shows who started it (kind stays "recheck")."""
    app = db.get(App, finding.app_id)
    if app is None:
        raise ScanRefused("app gone")
    if finding.source == "uptime":
        raise ScanRefused(
            f"Uptime is checked {check_every(app.uptime_minutes)}; this issue closes "
            "by itself when the app is back up."
        )
    if finding.source == SITE_WATCH_SOURCE:
        raise ScanRefused(
            "The site content watch looks again by itself (Monitoring, Schedules); this issue "
            "closes when the page is back as it was."
        )
    kind = recheck_kind(finding)
    if not allow_attack and kind in CHECKS and CHECKS[kind].attack:
        raise ScanRefused(
            f"Re-checking this issue runs {CHECKS[kind].label}, an attack-style check; start it "
            "from the SecFlash dashboard"
        )
    if kind in NO_RECHECK:
        raise ScanRefused(
            f"{CHECKS[kind].label} sends real exploit requests, so it has no one-click re-check; "
            "run it from New report, after its warning"
        )
    scan = create_scan(db, app, kind, trigger=trigger)
    scan.kind = "recheck"
    scan.summary = {"finding_id": finding.id, "check": finding.source}
    db.flush()
    return scan


def is_partial(scan: Scan) -> bool:
    """Done, but some of its checks failed."""
    return scan.status == "done" and bool((scan.summary or {}).get("failed_checks"))


def rerun_plan(db: Session, scan: Scan, app: App) -> tuple[list[str], dict[str, Any]]:
    """The checks a scan ran and their options, to run them again. Options come from the scan's
    summary, or (scans from before it kept them) from its jobs."""
    summary = scan.summary or {}
    if summary.get("kinds"):
        kinds = [str(k) for k in summary["kinds"]]
    elif scan.kind == "full":
        kinds = [k for k in full_scan_kinds() if k != "code_scan" or app.repo]
        if not app.url:
            kinds = [k for k in kinds if k in code_kinds()]
    else:
        kinds = [scan.kind]
    options: dict[str, Any] = dict(summary.get("options") or {})
    if not options:
        for job in db.scalars(select(Job).where(Job.scan_id == scan.id).order_by(Job.id)):
            opts = (job.payload or {}).get("options")
            if job.kind in kinds and isinstance(opts, dict):
                options.setdefault(job.kind, opts)
    return kinds, options


def retry_scan(
    db: Session, scan: Scan, *, allow_attack: bool = True, trigger: str = "manual"
) -> Scan:
    """Start a new scan of the same app with the same checks and options as a failed, partly
    failed or cancelled one. allow_attack=False (MCP) refuses one with attack-style checks; the
    dashboard warns before it asks with allow_attack=True."""
    if scan.status not in ("failed", "cancelled") and not is_partial(scan):
        raise ScanRefused("only a failed, partly failed or cancelled scan can be retried")
    app = db.get(App, scan.app_id)
    if app is None:
        raise ScanRefused("app gone")
    if scan.kind == "recheck":
        finding = db.get(Finding, (scan.summary or {}).get("finding_id") or 0)
        if finding is None:
            raise ScanRefused("the issue this re-check was for is gone")
        new = create_recheck(db, finding, allow_attack=allow_attack)
    else:
        kinds, options = rerun_plan(db, scan, app)
        attacks = [k for k in kinds if k in attack_kinds()]
        if attacks and not allow_attack:
            labels = ", ".join(CHECKS[k].label for k in attacks)
            raise ScanRefused(
                f"This scan ran attack-style checks ({labels}); retry it from the SecFlash "
                "dashboard"
            )
        new = create_scan(db, app, trigger=trigger, kinds=kinds, options=options or None)
    new.summary = {**(new.summary or {}), "retry_of": scan.id}
    db.flush()
    return new


def cancel_scan(db: Session, scan: Scan, *, actor: str = "user") -> Scan:
    """Cancel a queued or running scan. Queued jobs are dropped now; a running one is stopped by
    its worker, which sees the scan "cancelling" (worker.cancel). The scan ends "cancelled" once
    nothing of it runs; what had finished stays."""
    if scan.status not in LIVE:
        raise ScanRefused(
            f"this scan is {scan.status}; only a queued or running one can be cancelled"
        )
    if scan.status == "cancelling":
        return scan
    # Locked, so a worker can't claim one of them while they are dropped.
    list(db.scalars(select(Job).where(Job.scan_id == scan.id).with_for_update()))
    _drop_queued(db, scan)
    scan.status = "cancelling"
    scan.progress = "Cancelling"
    log_event(
        db,
        "scan_cancelled",
        f"{scan.kind} scan cancelled",
        app_id=scan.app_id,
        actor=actor,
        data={"scan_id": scan.id},
    )
    db.flush()
    maybe_close_scan(db, scan)  # nothing running: it ends now
    return scan


def delete_scan(db: Session, scan: Scan, *, actor: str = "user") -> Event:
    """Delete one finished scan. Its jobs go with it; the issues it found and their history stay
    (they only lose the link to this scan), and its report link answers not found."""
    if scan.status not in FINISHED:
        raise ScanRefused("this scan is still going; cancel it first")
    event = log_event(
        db,
        "scan_deleted",
        f"{scan.kind} scan #{scan.id} deleted",
        app_id=scan.app_id,
        actor=actor,
        data={"scan_id": scan.id},
    )
    db.delete(scan)
    db.flush()
    return event


def scan_started(db: Session, scan: Scan, label: str) -> None:
    if scan.status == "queued":
        scan.status = "running"
        scan.started_at = utcnow()
    if scan.status != "cancelling":
        scan.progress = label
    db.flush()


def maybe_close_scan(db: Session, scan: Scan) -> None:
    """Mark the scan done once no job of it is queued or running; a cancelled one ends
    "cancelled" once its running job has stopped."""
    if scan.status == "cancelling":
        _drop_queued(db, scan)  # a follow-up queued while it was stopping
    open_jobs = db.scalar(
        select(func.count())
        .select_from(Job)
        .where(Job.scan_id == scan.id, Job.status.in_(["queued", "running"]))
    )
    if open_jobs:
        return
    if scan.status == "cancelling":
        _close_cancelled(db, scan)
        return
    failed = list(
        db.scalars(select(Job.kind).where(Job.scan_id == scan.id, Job.status == "failed"))
    )
    scan.status = "failed" if failed and _all_failed(db, scan) else "done"
    scan.finished_at = utcnow()
    scan.progress = ""
    summary = dict(scan.summary or {})
    if failed:
        summary["failed_checks"] = failed
    scan.summary = summary
    uploads.close_for_scan(db, scan)  # its uploaded file is deleted whatever the outcome
    app = db.get(App, scan.app_id)
    if app is not None:
        from app.services.reports import scan_scores  # reports imports more than scans may
        from app.services.trends import open_counts

        # A new dict, so the JSON column sees the change.
        scan.summary = {
            **summary,
            "report_scores": scan_scores(db, scan, app),
            # For the Trends charts: open issues by severity after this report.
            "open_counts": open_counts(db, app.id),
        }
        app.last_scan_at = scan.finished_at
        check_score_drop(db, app, scan)
        from app.services.github_issues import queue_after_scan as queue_github_issues

        queue_github_issues(db, scan, app)  # a worker job of its own: it never fails the scan
        what = "failed" if scan.status == "failed" else "finished"
        log_event(
            db,
            "scan_finished",
            f"{scan.kind} scan {what}",
            app_id=app.id,
            data={"scan_id": scan.id, "failed_checks": failed},
        )
    db.flush()


def _drop_queued(db: Session, scan: Scan) -> None:
    now = utcnow()
    for job in db.scalars(select(Job).where(Job.scan_id == scan.id, Job.status == "queued")):
        job.status = "cancelled"
        job.finished_at = now
        job.last_error = "cancelled"
    db.flush()


def _close_cancelled(db: Session, scan: Scan) -> None:
    """End a cancelled scan: what finished is kept (its findings were saved as each check ended)
    and the checks that never ran or were stopped are listed. No score-drop alert for a part
    scan, and no report."""
    rows = db.execute(select(Job.kind, Job.status).where(Job.scan_id == scan.id)).all()
    scan.status = "cancelled"
    scan.finished_at = utcnow()
    scan.progress = ""
    summary = dict(scan.summary or {})
    summary["cancelled_checks"] = [k for k, st in rows if st == "cancelled"]
    failed = [k for k, st in rows if st == "failed"]
    if failed:
        summary["failed_checks"] = failed
    scan.summary = summary
    app = db.get(App, scan.app_id)
    uploads.close_for_scan(db, scan)  # its uploaded file is deleted whatever the outcome
    if app is not None and (scan.started_at is not None or app.last_scan_at is not None):
        # Counts for the schedule, so a cancelled scheduled scan isn't queued again at once (an
        # app never scanned stays unscheduled until a scan of it really ran).
        app.last_scan_at = scan.finished_at
    db.flush()


def _all_failed(db: Session, scan: Scan) -> bool:
    ok = db.scalar(
        select(func.count()).select_from(Job).where(Job.scan_id == scan.id, Job.status == "done")
    )
    return not ok
