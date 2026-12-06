"""Worker loop: claim a job, run its handler, record the result, close the scan.

Server audits (job kind server_audit), protection Verify (server_verify), a report's PDF file (job
kind report_pdf, heavy: it starts Chromium and has its own cancel watch), the GitHub issues sync
(job kind github_issues), pull request reviews (job kind change_review), the threat sync
(threat_sync), the drift check (drift_check), the daily look for new subdomains (new_names_check),
the site content watch (site_watch), the DMARC reports (dmarc_read, dmarc_test), the host watch
(host_watch), the updates and backup watch (server_watch), the malware watch (malware_look, and
malware_scan, heavy: YARA-X), a backup file (job kind backup, worker.jobs.backup), account emails
(job kind account_email), the weekly digest (job kind weekly_digest) and alert deliveries
(deliver_alert, deliver_bundle for alerts a channel held back, alert_repeat for a critical alert
nobody looked at, and pagerduty_resolve for an incident whose issues are all closed) run here too,
outside the app scan flow, and check_file's Opengrep part (file_opengrep) where no light worker
runs. The threat sync, drift check, site watch and DMARC reports are queued by worker.light.
Between jobs the loop runs worker.housekeeping every 30 seconds (what is due goes on the queue:
worker.scheduling) and looks for new repo commits on the Schedules page timing.
A web check that reaches a repo-only app (no website) fails at once with a plain reason.
While the install is suspended (worker.scheduling.stands_still) the loop queues and runs nothing.
One job at a time per process. A scan's job runs under a CancelWatch: when the scan is cancelled
its tools are stopped and whatever the job was about to save is thrown away (the job ends
"cancelled", never retried).
Uses: worker.queue, worker.jobs, worker.cancel, worker.scheduling, worker.housekeeping,
app.services (scans, backups, change_reviews and the job kinds of the others).
The queueing and housekeeping names stay importable from here.
Used by: `python -m worker`, worker.light (run_one).
"""

import contextlib
import logging
import time
import traceback
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.models import App, Job, Scan
from app.services import backups, change_reviews
from app.services.account_mail import KIND as ACCOUNT_EMAIL_KIND
from app.services.alert_followup import REPEAT_KIND
from app.services.channel_rules import BUNDLE_JOB
from app.services.digest import KIND as DIGEST_KIND
from app.services.github_issues import KIND as GITHUB_ISSUES_KIND
from app.services.pages import KIND as PAGE_RESOLVE_KIND
from app.services.report_pdf import KIND as PDF_KIND
from app.services.scans import maybe_close_scan, scan_started
from core.checks import CHECKS, code_kinds
from core.config import get_settings
from core.logs import setup_worker_logging
from worker import queue
from worker.cancel import POLL_SECONDS, CancelWatch, JobCancelled
from worker.housekeeping import HOUSEKEEPING_SECONDS, housekeeping, reap, sweep_uploads
from worker.jobs import file_opengrep, handlers
from worker.jobs.backup import run_backup
from worker.jobs.base import NO_SITE, JobContext, JobSkipped
from worker.jobs.change_review.run import run_change_review
from worker.jobs.cloud.run import KIND as CLOUD_KIND
from worker.jobs.cloud.run import run_cloud_check
from worker.jobs.deliver import deliver, deliver_bundle, resolve_page, send_account_email
from worker.jobs.detect.run import KIND as HOST_WATCH_KIND
from worker.jobs.detect.run import run_host_watch
from worker.jobs.digest import run_digest
from worker.jobs.dmarc.run import READ_KIND as DMARC_READ_KIND
from worker.jobs.dmarc.run import TEST_KIND as DMARC_TEST_KIND
from worker.jobs.dmarc.run import run_dmarc_read, run_dmarc_test
from worker.jobs.drift.run import KIND as DRIFT_KIND
from worker.jobs.drift.run import run_drift_check
from worker.jobs.followup import resend
from worker.jobs.github_issues import run_github_issues
from worker.jobs.malware.run import LOOK_KIND as MALWARE_LOOK
from worker.jobs.malware.run import SCAN_KIND as MALWARE_SCAN
from worker.jobs.malware.run import run_look as run_malware_look
from worker.jobs.malware.run import run_scan as run_malware_scan
from worker.jobs.new_names import KIND as NEW_NAMES_KIND
from worker.jobs.new_names import run_new_names_check
from worker.jobs.report_pdf import run_report_pdf
from worker.jobs.server.audit import KIND as SERVER_AUDIT
from worker.jobs.server.audit import run_server_audit
from worker.jobs.server.health import KIND as SERVER_HEALTH_KIND
from worker.jobs.server.health import run_server_health
from worker.jobs.server.verify import KIND as SERVER_VERIFY
from worker.jobs.server.verify import run_verify
from worker.jobs.server.watch import KIND as SERVER_WATCH_KIND
from worker.jobs.server.watch import run_server_watch
from worker.jobs.site_watch.run import KIND as SITE_WATCH_KIND
from worker.jobs.site_watch.run import run_site_watch
from worker.jobs.threats.health import KIND as PACKAGE_HEALTH_KIND
from worker.jobs.threats.health import run_health
from worker.jobs.threats.latest import KIND as LATEST_KIND
from worker.jobs.threats.latest import run_latest
from worker.jobs.threats.run import KIND as THREAT_KIND
from worker.jobs.threats.run import run_threat_sync
from worker.scheduling import (
    commit_poll_due,
    poll_repo_commits,
    queue_due_audits,
    queue_due_scans,
    queue_light_checks,
    queue_nightly_backup,
    stands_still,
)

log = logging.getLogger("secflash.worker")

LIGHT_ONLY = frozenset({file_opengrep.KIND})  # left to worker.light while it runs


def run_one(
    db: Session,
    *,
    cancel_poll: float | None = None,
    kinds: Iterable[str] | None = None,
    skip: Iterable[str] = (),
) -> bool:
    """Run one job if there is one. Returns False when the queue was empty. cancel_poll: how
    often (seconds) a scan's job asks whether the scan was cancelled (tests ask often). kinds
    and skip: see queue.claim."""
    job = queue.claim(db, kinds=kinds, skip=skip)
    if job is None:
        return False
    if job.kind == file_opengrep.KIND:
        # A request waits on it. No error text reaches last_error or a log: a database error
        # can quote the payload, and so the file.
        try:
            file_opengrep.run_job(db, job)
            queue.finish(db, job)
        except Exception:  # noqa: BLE001
            db.rollback()
            job.payload = {}
            queue.fail(db, job, "the file check failed")
        return True
    # Locked (fresh) until scan_started commits, so a cancel at this moment isn't overwritten by
    # "running".
    scan = db.get(Scan, job.scan_id, with_for_update=True) if job.scan_id else None
    app_id = job.payload.get("app_id")
    app = db.get(App, app_id) if app_id else None
    watch = (
        CancelWatch(get_sessionmaker(), scan.id, job.kind, **_poll(cancel_poll))
        if scan is not None
        else None
    )
    try:
        if job.kind == "deliver_alert":
            deliver(db, int(job.payload["alert_id"]), only=job.payload.get("only"))
            queue.finish(db, job)
            return True
        if job.kind == BUNDLE_JOB:
            deliver_bundle(db, str(job.payload["channel"]))
            queue.finish(db, job)
            return True
        if job.kind == REPEAT_KIND:
            resend(db, int(job.payload["alert_id"]), last_try=job.attempts >= job.max_attempts)
            queue.finish(db, job)
            return True
        if job.kind == PAGE_RESOLVE_KIND:
            resolve_page(db, int(job.payload["alert_id"]))
            queue.finish(db, job)
            return True
        if job.kind == ACCOUNT_EMAIL_KIND:
            send_account_email(db, job)
            queue.finish(db, job)
            return True
        if job.kind == CLOUD_KIND:
            run_cloud_check(db, job)
            queue.finish(db, job)
            return True
        if job.kind == THREAT_KIND:
            run_threat_sync(db, job)
            queue.finish(db, job)
            return True
        if job.kind == DRIFT_KIND:
            run_drift_check(db, job)
            queue.finish(db, job)
            return True
        if job.kind == NEW_NAMES_KIND:
            run_new_names_check(db, job)
            queue.finish(db, job)
            return True
        if job.kind == SITE_WATCH_KIND:
            run_site_watch(db, job)
            queue.finish(db, job)
            return True
        if job.kind == LATEST_KIND:
            run_latest(db)
            queue.finish(db, job)
            return True
        if job.kind == PACKAGE_HEALTH_KIND:
            run_health(db)
            queue.finish(db, job)
            return True
        if job.kind == SERVER_HEALTH_KIND:
            run_server_health(db, job)
            queue.finish(db, job)
            return True
        if job.kind == HOST_WATCH_KIND:
            run_host_watch(db, job)
            queue.finish(db, job)
            return True
        if job.kind == SERVER_WATCH_KIND:
            run_server_watch(db, job)
            queue.finish(db, job)
            return True
        if job.kind == DMARC_READ_KIND:
            run_dmarc_read(db, job)
            queue.finish(db, job)
            return True
        if job.kind == DMARC_TEST_KIND:
            run_dmarc_test(db, job)
            queue.finish(db, job)
            return True
        if job.kind == MALWARE_LOOK:
            run_malware_look(db, job)
            queue.finish(db, job)
            return True
        if job.kind == MALWARE_SCAN:
            run_malware_scan(db, job)
            queue.finish(db, job)
            return True
        if job.kind == backups.KIND:
            run_backup(db, job)
            queue.finish(db, job)
            return True
        if job.kind == DIGEST_KIND:
            run_digest(db, job)
            queue.finish(db, job)
            return True
        if job.kind == GITHUB_ISSUES_KIND:
            run_github_issues(db, job.payload)
            queue.finish(db, job)
            return True
        if job.kind == change_reviews.KIND:
            run_change_review(db, job)
            queue.finish(db, job)
            return True
        if job.kind == PDF_KIND:
            run_report_pdf(db, job, poll=cancel_poll or POLL_SECONDS)
            queue.finish(db, job)
            return True
        if job.kind == SERVER_AUDIT:
            run_server_audit(db, job)
            queue.finish(db, job)
            return True
        if job.kind == SERVER_VERIFY:
            run_verify(db, job)
            queue.finish(db, job)
            return True
        if app is not None and not app.url and job.kind not in code_kinds():
            # app.services.scans refuses these for a repo-only app; this is the last stop.
            raise JobSkipped(NO_SITE)
        handler = handlers().get(job.kind)
        if handler is None:
            raise JobSkipped(f"no handler for {job.kind}")
        if app is None:
            raise JobSkipped("app no longer exists")
        if scan is not None:
            scan_started(db, scan, CHECKS[job.kind].label if job.kind in CHECKS else job.kind)
            db.commit()
        with watch or contextlib.nullcontext():
            handler(JobContext(db=db, job=job, app=app, scan=scan))
            if watch is not None and watch.cancelled.is_set():
                raise JobCancelled()  # cancelled as it finished: what it saw may be cut short
            db.commit()
        queue.finish(db, job)
    except JobCancelled:
        db.rollback()
        queue.cancel(db, job)
    except JobSkipped as exc:
        db.rollback()
        if watch is not None and watch.cancelled.is_set():
            queue.cancel(db, job)
        else:
            job.attempts = job.max_attempts
            queue.fail(db, job, str(exc))
    except Exception as exc:
        db.rollback()
        if watch is not None and watch.cancelled.is_set():
            queue.cancel(db, job)  # its tool was stopped on purpose: not a failure
        else:
            log.warning("job %s (%s) failed: %s", job.id, job.kind, exc)
            queue.fail(db, job, f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=3)}")
    if scan is not None:
        db.refresh(scan)
        maybe_close_scan(db, scan)
        db.commit()
    return True


def _poll(seconds: float | None) -> dict[str, float]:
    return {} if seconds is None else {"poll": seconds}


def main() -> None:
    setup_worker_logging()
    settings = get_settings()
    make = get_sessionmaker()
    last_housekeeping = 0.0
    last_commit_poll = 0.0
    log.info("worker started")
    # Whatever this worker held when it last stopped (a crash, an OOM kill) isn't running now.
    with make() as db:
        reap(db, mine=queue.worker_id())
    while True:
        ran = False
        try:
            with make() as db:
                if stands_still(db):
                    time.sleep(settings.worker_poll_seconds)
                    continue
                if time.monotonic() - last_housekeeping > HOUSEKEEPING_SECONDS:
                    housekeeping(db)
                    last_housekeeping = time.monotonic()
                if commit_poll_due(db, time.monotonic() - last_commit_poll):
                    try:
                        poll_repo_commits(db)
                    except Exception as exc:  # GitHub being down never stops the queue
                        log.warning("commit poll failed: %s", exc)
                    last_commit_poll = time.monotonic()
                # check_file's Opengrep part is the light worker's when one runs: one process,
                # so two never run at once.
                ran = run_one(db, skip=LIGHT_ONLY if settings.light_worker_runs else ())
        except Exception as exc:  # a database blip must not kill the worker; try again shortly
            log.warning("worker loop failed, retrying: %s", exc)
        if not ran:
            time.sleep(settings.worker_poll_seconds)


__all__ = [
    "HOUSEKEEPING_SECONDS",
    "Job",
    "commit_poll_due",
    "housekeeping",
    "main",
    "poll_repo_commits",
    "queue_due_audits",
    "queue_due_scans",
    "queue_light_checks",
    "queue_nightly_backup",
    "reap",
    "run_one",
    "stands_still",
    "sweep_uploads",
]
