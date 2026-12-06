"""The light worker: a second, small process that only takes short jobs (alerts, machine health,
hosting checks, the threat sync, the expiry look, the newest-version check, the package health
lookup, the drift check, the daily look for new subdomains, the site content watch, the DMARC
reports mailbox, the host watch, the updates and backup watch, the malware watch's five-minute look
(YARA-X itself runs in the main worker), a backup file, check_file's one-file Opengrep run), so a
long scan in the main worker can't hold them up. It never runs Chromium, ZAP or any scan check;
those stay one at a time in the main worker (rule 6). It also queues the few things that must stay
on time while the main worker is busy (and looks once a minute for apps that turned slow,
worker.jobs.slow; every 30 seconds for heartbeats that missed their ping, worker.jobs.heartbeats;
and for tonight's backup), and on start takes back whatever it held when it last stopped. A
suspended install stands still here too.

Uses: worker.queue, worker.main (run_one), worker.scheduling (queue_nightly_backup,
stands_still), worker.housekeeping (reap),
app.services.backups, worker.jobs (cloud.run, detect.run,
drift.run, dmarc.run, heartbeats, malware.run, new_names, server.health, server.watch,
site_watch.run, slow, threats.health, threats.latest,
threats.run, uptime), app.db.
Used by: docker-compose.yml (worker-light), tests/test_light_worker.py.
"""

import logging
import time

from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.services.account_mail import KIND as ACCOUNT_EMAIL_KIND
from app.services.alert_followup import REPEAT_KIND
from app.services.backups import KIND as BACKUP_KIND
from app.services.channel_rules import BUNDLE_JOB
from app.services.pages import KIND as PAGE_RESOLVE_KIND
from core.config import get_settings
from core.logs import setup_worker_logging
from worker import queue
from worker.housekeeping import reap
from worker.jobs.cloud.run import KIND as CLOUD_KIND
from worker.jobs.cloud.run import queue_due_cloud_checks
from worker.jobs.detect.run import KIND as HOST_WATCH_KIND
from worker.jobs.detect.run import queue_due_host_watch
from worker.jobs.dmarc.run import READ_KIND as DMARC_READ_KIND
from worker.jobs.dmarc.run import TEST_KIND as DMARC_TEST_KIND
from worker.jobs.dmarc.run import queue_due_dmarc
from worker.jobs.drift.run import KIND as DRIFT_KIND
from worker.jobs.drift.run import queue_due_drift
from worker.jobs.file_opengrep import KIND as FILE_OPENGREP_KIND
from worker.jobs.heartbeats import check_heartbeats
from worker.jobs.malware.run import LOOK_KIND as MALWARE_LOOK_KIND
from worker.jobs.malware.run import queue_due_malware
from worker.jobs.new_names import KIND as NEW_NAMES_KIND
from worker.jobs.new_names import queue_due_new_names
from worker.jobs.server.health import KIND as HEALTH_KIND
from worker.jobs.server.health import queue_due_health
from worker.jobs.server.watch import KIND as SERVER_WATCH_KIND
from worker.jobs.server.watch import queue_due_server_watch
from worker.jobs.site_watch.run import KIND as SITE_WATCH_KIND
from worker.jobs.site_watch.run import queue_due_site_watch
from worker.jobs.slow import check_slow_apps
from worker.jobs.threats.health import KIND as PACKAGE_HEALTH_KIND
from worker.jobs.threats.health import queue_due_health as queue_due_package_health
from worker.jobs.threats.latest import KIND as LATEST_KIND
from worker.jobs.threats.latest import queue_due_latest
from worker.jobs.threats.run import KIND as THREAT_KIND
from worker.jobs.threats.run import queue_due_threat_sync
from worker.jobs.uptime import EXPIRY_KIND
from worker.main import run_one
from worker.scheduling import queue_nightly_backup, stands_still

log = logging.getLogger("secflash.worker.light")

LIGHT_KINDS = frozenset(
    {
        "deliver_alert",
        BUNDLE_JOB,
        REPEAT_KIND,
        PAGE_RESOLVE_KIND,
        ACCOUNT_EMAIL_KIND,
        HEALTH_KIND,
        HOST_WATCH_KIND,
        SERVER_WATCH_KIND,
        MALWARE_LOOK_KIND,
        CLOUD_KIND,
        THREAT_KIND,
        EXPIRY_KIND,
        LATEST_KIND,
        PACKAGE_HEALTH_KIND,
        DRIFT_KIND,
        NEW_NAMES_KIND,
        SITE_WATCH_KIND,
        DMARC_READ_KIND,
        DMARC_TEST_KIND,
        BACKUP_KIND,
        FILE_OPENGREP_KIND,  # check_file's Opengrep part: this worker only, while it runs
    }
)
HOUSEKEEPING_SECONDS = 30


def housekeeping(db: Session) -> None:
    """One step failing never stops the next: each waits for the next loop."""
    steps = (
        queue_due_health,
        queue_due_host_watch,
        queue_due_server_watch,
        queue_due_malware,  # the five-minute look, and tonight's check of every file
        queue_due_cloud_checks,
        queue_due_threat_sync,
        queue_due_latest,
        queue_due_package_health,  # a no-op while the switch in Settings is off
        queue_due_drift,
        queue_due_new_names,  # crt.sh once a day per watched domain; nothing while its alert is off
        queue_due_site_watch,
        queue_due_dmarc,
        check_slow_apps,  # reads Gatus's recorded times; a no-op while its alert is off
        check_heartbeats,  # the database only: missed pings and the ones that came back
        queue_nightly_backup,  # once a night, and only with a backup password set
    )
    for step in steps:
        try:
            step(db)
        except Exception as exc:  # noqa: BLE001 (keeps the light worker alive)
            db.rollback()
            log.warning("%s failed: %s", step.__name__, exc)


def main() -> None:
    setup_worker_logging()
    settings = get_settings()
    make = get_sessionmaker()
    last = 0.0
    log.info("light worker started")
    # Whatever this worker held when it last stopped (a crash, an OOM kill) isn't running now.
    # Only that: a long scan the main worker is still running is not this worker's to take.
    with make() as db:
        reap(db, mine=queue.worker_id(), kinds=LIGHT_KINDS)
    while True:
        ran = False
        try:
            with make() as db:
                if stands_still(db):
                    time.sleep(settings.worker_poll_seconds)
                    continue
                if time.monotonic() - last > HOUSEKEEPING_SECONDS:
                    housekeeping(db)
                    last = time.monotonic()
                ran = run_one(db, kinds=LIGHT_KINDS)
        except Exception:
            log.exception("light worker loop failed")
        if not ran:
            time.sleep(settings.worker_poll_seconds)


if __name__ == "__main__":
    main()
