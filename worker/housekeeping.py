"""What the main worker's loop does between jobs, every HOUSEKEEPING_SECONDS: takes back stale jobs
(reap), queues what is due (worker.scheduling; held alert bundles, the weekly digest, the timed test
alert, repeats and reminders, new template runs), opens snoozed issues whose day has come, refreshes
nuclei-templates (weekly), exploit data and the country database (monthly), cleans up old data once
a day (the retention window) and deletes old uploads (sweep_uploads).
Uses: worker.queue, worker.scheduling, worker.maintenance, worker.jobs (geo, nuclei_release,
uptime, uploads.session), app.services (scans, change_reviews, snooze, uploads, upload_parts,
channel_rules, digest, alert_tests, alert_followup). Used by: worker.main, worker.light (reap).
"""

import logging
from collections.abc import Callable, Iterable

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Scan
from app.services import change_reviews, snooze, upload_parts, uploads
from app.services.alert_followup import queue_due_reminders, queue_due_repeats
from app.services.alert_tests import queue_due_test
from app.services.channel_rules import queue_due_bundles
from app.services.digest import queue_due_digest
from app.services.scans import maybe_close_scan
from worker import queue
from worker.jobs.geo import refresh_geo_db
from worker.jobs.nuclei_release import queue_new_template_runs
from worker.jobs.uploads import session as upload_session
from worker.jobs.uptime import sync_gatus_config
from worker.maintenance import (
    daily_cleanup,
    prune_js_cache,
    refresh_exploit_data,
    refresh_nuclei_templates,
)
from worker.scheduling import queue_due_audits, queue_due_scans, queue_light_checks

log = logging.getLogger("secflash.worker")

HOUSEKEEPING_SECONDS = 30


def reap(db: Session, *, mine: str | None = None, kinds: Iterable[str] | None = None) -> None:
    """Requeue or fail jobs a dead worker left running, close scans that are now finished, and
    mark a pull request review whose job is given up on as failed. With mine (a worker
    starting): only what that worker held, of these kinds; without (housekeeping): whatever has
    run past the time (worker.queue.reap_stale)."""
    for job in queue.reap_stale(db, mine=mine, kinds=kinds):
        if job.status == "failed" and job.kind == change_reviews.KIND:
            change_reviews.job_died(db, job)
        if job.status in ("failed", "cancelled") and job.scan_id:
            scan = db.get(Scan, job.scan_id)
            if scan is not None:
                maybe_close_scan(db, scan)
    db.commit()


def sweep_uploads(db: Session) -> int:
    """Delete uploaded files that should be gone (app.services.uploads.sweep), uploads in parts
    that stopped arriving (app.services.upload_parts.sweep) and unpacked trees a killed worker
    left behind. Returns how many files and trees went."""
    gone = uploads.sweep(db) + upload_parts.sweep(db)
    return gone + upload_session.clear_stale_trees()


def _wake_snoozed(db: Session) -> None:
    snooze.wake_due(db)
    db.commit()


def housekeeping(db: Session) -> None:
    """What the loop does between jobs, every HOUSEKEEPING_SECONDS. One step failing never stops
    the next, or the queue: it is logged and waits for the next pass."""
    steps: tuple[tuple[str, Callable[[], object]], ...] = (
        ("taking back stale jobs", lambda: reap(db)),
        ("queuing scheduled scans", lambda: queue_due_scans(db)),
        ("queuing scheduled server audits", lambda: queue_due_audits(db)),
        ("queuing timed checks", lambda: queue_light_checks(db)),
        ("snooze wake-up", lambda: _wake_snoozed(db)),  # issues whose day has come open again
        ("held alert release", lambda: queue_due_bundles(db, utcnow())),
        ("weekly digest check", lambda: queue_due_digest(db, utcnow())),  # at the picked hour
        ("timed test alert check", lambda: queue_due_test(db, utcnow())),
        ("unopened critical alerts", lambda: queue_due_repeats(db, utcnow())),  # sent again
        ("open issue reminders", lambda: queue_due_reminders(db, utcnow())),
        ("Gatus config sync", lambda: sync_gatus_config(db)),
        ("nuclei-templates refresh", refresh_nuclei_templates),  # failed: the old ones stay
        ("queuing new template runs", lambda: queue_new_template_runs(db)),  # once per release
        ("exploit data refresh", refresh_exploit_data),  # KEV hourly, EPSS daily
        ("js-cache prune", prune_js_cache),
        ("uploaded file sweep", lambda: sweep_uploads(db)),  # scanned, cancelled or 24 hours old
        ("data cleanup", lambda: daily_cleanup(db)),  # a no-op until a day has passed
        ("country database refresh", refresh_geo_db),  # monthly; the data flow map works without
    )
    for what, step in steps:
        try:
            step()
        except Exception as exc:
            db.rollback()
            log.warning("%s failed: %s", what, exc)
