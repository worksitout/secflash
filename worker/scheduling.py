"""What the worker queues by itself: due scheduled scans and server audits, a code scan when a
repo gets new commits, tonight's backup, the timed light checks when no light worker runs, and
stands_still (a suspended install queues and runs nothing).
Uses: app.services (scans, server_audits, schedules, backups, suspension, repo_hosts),
worker.jobs (cloud.run, server.health, detect.run, dmarc.run, server.watch, malware.run, slow,
uptime, heartbeats, new_names),
core.config.
Used by: worker.main (the loop), worker.housekeeping, worker.light.
"""

import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Scan, Server
from app.services import backups, schedules, suspension
from app.services.repo_hosts import Backend, backend, host_key
from app.services.scans import LIVE, ScanRefused, create_scan
from app.services.server_audits import AuditRefused, latest_audit_at, start_audit
from core.config import get_settings
from core.repo_hosts import RepoError
from worker.jobs.cloud.run import queue_due_cloud_checks
from worker.jobs.detect.run import queue_due_host_watch
from worker.jobs.dmarc.run import queue_due_dmarc
from worker.jobs.heartbeats import check_heartbeats
from worker.jobs.malware.run import queue_due_malware
from worker.jobs.new_names import queue_due_new_names
from worker.jobs.server.health import queue_due_health
from worker.jobs.server.watch import queue_due_server_watch
from worker.jobs.slow import check_slow_apps
from worker.jobs.uptime import sync_gatus_config

log = logging.getLogger("secflash.worker")


def queue_due_scans(db: Session) -> int:
    """Start a scheduled full scan for each active app whose last scan is too old. Apps never
    scanned wait: their first scan is chosen by a person in the New scan pop-up."""
    count = 0
    now = utcnow()
    # Previews are never scheduled (they are short-lived copies; CI or a person starts them).
    active = select(App).where(App.status == "active", App.parent_id.is_(None))
    for app in db.scalars(active):
        if app.last_scan_at is None or app.schedule_hours <= 0:
            continue  # never scanned, or its schedule is off
        if app.last_scan_at > now - timedelta(hours=app.schedule_hours):
            continue  # not due: decided from the row, so only a due app costs a query
        busy = db.scalar(select(Scan.id).where(Scan.app_id == app.id, Scan.status.in_(LIVE)))
        if busy is not None:
            continue
        try:
            create_scan(db, app, "full", trigger="schedule")
            count += 1
        except ScanRefused:
            continue
    db.commit()
    return count


def queue_due_audits(db: Session) -> int:
    """Start a scheduled outside-in audit of each server whose last audit is older than its
    schedule. Like apps, a server waits for its first audit to be started by a person. The last
    audit's start time counts, so a failing audit retries on the schedule, not every loop."""
    count = 0
    now = utcnow()
    for server in db.scalars(select(Server).where(Server.schedule_hours > 0)):
        last = latest_audit_at(db, server.id)
        if last is None or last > now - timedelta(hours=server.schedule_hours):
            continue
        try:
            start_audit(db, server, scheduled=True)
            count += 1
        except AuditRefused:
            continue
    db.commit()
    return count


def commit_poll_due(db: Session, seconds_since_last: float) -> bool:
    """Whether to look for new commits, on the saved timing (never while it is off)."""
    every = schedules.every(db, schedules.COMMIT_POLL)
    return every is not None and seconds_since_last > every.total_seconds()


def poll_repo_commits(db: Session) -> int:
    """Re-run the code scan of apps whose repo branch moved since the last code scan. Only apps
    whose code was scanned before are polled: one or two small API calls each, to the app's repo
    host (GitHub, GitLab or Bitbucket; a host that isn't connected is skipped). A commit gets
    one try: a scan that failed or was cancelled waits for the next commit or a person."""
    count = 0
    apps = db.scalars(
        select(App).where(
            App.status == "active",
            App.parent_id.is_(None),  # a preview's code is its parent's
            App.repo.is_not(None),
            App.repo_last_sha.is_not(None),
        )
    )
    hosts: dict[str, Backend | None] = {}
    for app in apps:
        busy = db.scalar(select(Scan.id).where(Scan.app_id == app.id, Scan.status.in_(LIVE)))
        if busy is not None or not app.repo:
            continue
        key = host_key(app)
        if key not in hosts:
            try:
                hosts[key] = backend(db, key)
            except RepoError:
                hosts[key] = None  # not connected
        host = hosts[key]
        if host is None:
            continue
        try:
            branch = app.repo_branch or host.check_repo(app.repo)["default_branch"]
            sha = host.branch_sha(app.repo, branch)
        except RepoError as exc:
            log.warning("commit check for app %s failed: %s", app.id, exc)
            continue
        if sha is not None and sha not in (app.repo_last_sha, app.repo_tried_sha):
            try:
                create_scan(db, app, trigger="commit", kinds=["code_scan"])
                app.repo_tried_sha = sha
                count += 1
            except ScanRefused:
                continue
    schedules.note_commit_poll(db)
    db.commit()
    return count


def queue_nightly_backup(db: Session) -> None:
    """Tonight's backup file, once a backup password is set (app.services.backups)."""
    backups.queue_due_nightly(db, utcnow())


def queue_light_checks(db: Session) -> None:
    """Hosting, machine health, host watch, updates watch and malware watch checks, the DMARC
    reports mailbox, the look for slow apps and for missed heartbeats, the daily look for new
    subdomains and tonight's backup, when no light worker does them: the dev stack and a plain
    `python -m worker` run this process alone. Both queuing could double a check."""
    if get_settings().light_worker_runs:
        return
    steps = (
        queue_due_cloud_checks,
        queue_due_health,
        queue_due_host_watch,
        queue_due_server_watch,
        queue_due_dmarc,
        queue_due_malware,
        queue_due_new_names,
        check_slow_apps,
        check_heartbeats,
        queue_nightly_backup,
    )
    for step in steps:
        try:
            step(db)
        except Exception as exc:  # the check waits for the next loop
            db.rollback()
            log.warning("%s failed: %s", step.__name__, exc)


def stands_still(db: Session) -> bool:
    """True while the install is suspended (app.services.suspension): the caller queues and runs
    nothing. Gatus is told to watch nothing, so no check and no alert leaves the box."""
    if not suspension.is_suspended(db):
        return False
    try:
        sync_gatus_config(db)
    except Exception as exc:  # the next loop writes it
        log.warning("Gatus config sync failed: %s", exc)
    return True
