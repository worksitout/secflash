"""The updates and backup watch of the box SecFlash runs on, every six hours unless someone set
another timing on the Schedules page (job kind server_watch, on the light worker): one read
through host-audit (files only), judged by worker.jobs.server.watch_rules, saved for the Server
page, with one alert when a problem starts. It also refreshes the "automatic security patches"
and "backups" rows, as their Verify would, so those never show a stale answer.

Only the local box: none of this can be read from outside another server. Never in cloud mode
(hostaudit.configured). These alerts wait for quiet hours like any other.
A nightly backup file SecFlash made itself counts as the last good backup when it is the newer one
(app.services.backups.with_local).
Uses: app.models (Job, Server, ServerProtection), app.services (alert_topics, alerts, alert_texts,
backups,
protections, schedules, server_watch), worker.jobs.server (hostaudit, posture, watch_rules),
worker.queue.
Used by: worker.main (kind "server_watch"), worker.scheduling (queuing with no light worker),
worker.light.
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Server, ServerProtection
from app.services import alert_topics, backups, schedules, server_watch
from app.services.alert_texts import texts
from app.services.alerts import create_alert
from worker.jobs.base import JobSkipped
from worker.jobs.server import hostaudit
from worker.jobs.server.posture import BACKUP_FRESH, EVALUATORS, Facts
from worker.jobs.server.watch_rules import judge
from worker.queue import enqueue

KIND = "server_watch"
# The rows the watch keeps fresh, and the host-audit part each one's evaluator reads.
REFRESHED = {"auto_patches": "unattended", "backups": "backup"}


def queue_due_server_watch(db: Session) -> None:
    if not hostaudit.configured():
        return
    server = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
    every = schedules.every(db, schedules.SERVER_WATCH)
    if server is None or every is None:
        return
    row = server_watch.row(db, server.id, server_watch.WATCH_ROW)
    if row is not None and row.verified_at and row.verified_at > utcnow() - every:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, {"server_id": server.id}, max_attempts=1)
        db.commit()


def _status(db: Session, server: Server, pid: str) -> str:
    row = server_watch.row(db, server.id, pid)
    return row.status if row is not None else ""


def _refresh_rows(db: Session, server: Server, facts: dict[str, Any], hours: int) -> None:
    """Write what this look saw on the two protection rows, unless a Verify of one is running."""
    fresh = timedelta(hours=hours) if hours else BACKUP_FRESH
    now = utcnow()
    for pid, part in REFRESHED.items():
        seen = facts.get(part)
        if not isinstance(seen, dict) or "error" in seen:
            continue
        row = server_watch.row(db, server.id, pid)
        if row is None:
            row = ServerProtection(server_id=server.id, protection_id=pid)
            db.add(row)
        elif row.verify_state != "idle":
            continue
        status, detail, evidence = EVALUATORS[pid](Facts(inside={part: seen}, backup_fresh=fresh))
        row.status, row.detail, row.evidence = status, detail[:1000], evidence
        row.verified_at = now


def run_server_watch(db: Session, job: Job) -> None:
    server = db.get(Server, int(job.payload["server_id"]))
    if server is None or not server.is_local:
        raise JobSkipped("the box SecFlash runs on no longer exists")
    row = server_watch.row(db, server.id, server_watch.WATCH_ROW, create=True)
    assert row is not None
    before = dict(row.evidence or {})
    now = utcnow()
    row.verified_at = now
    try:
        facts = backups.with_local(db, hostaudit.run_updates())
    except hostaudit.HostAuditError as exc:
        row.evidence = {**before, "error": str(exc)[:300]}
        db.commit()
        return
    hours = server_watch.backup_hours(db)
    state, problems = judge(
        before,
        facts,
        now,
        backup_hours=hours,
        auto_was_on=_status(db, server, "auto_patches") == "on",
        backup_was_on=_status(db, server, "backups") == "on",
    )
    already = set(before.get("alerted") or [])
    on = alert_topics.topics_on(db)
    words = texts(db)
    for problem in problems:
        if problem.id not in already and problem.topic in on:
            title, message = words.render(
                problem.kind, problem.text, server=server.name, **problem.facts
            )
            create_alert(db, problem.kind, title, message, severity=problem.severity)
    _refresh_rows(db, server, facts, hours)
    row.evidence = state
    db.commit()
