"""The host watch (job host_watch, light worker), every minute unless someone set another
timing on the Schedules page: one read-only look at the box SecFlash runs on through host-audit,
compared with the baseline. The first look records the baseline and stays quiet; later looks write
one detections row per change and queue the grouped alerts. A look that failed, or a part it
couldn't read, changes nothing. Never runs in the hosted version: hostaudit.configured() says no.

Each look asks twice: what the box looks like now (watch), then what happened since the last look
(events: logins, CPU, bytes sent, connections). The second keeps its own baseline and what
host-audit asked to be handed back, under "events" in the same row.

Uses: app.models, app.services (expected_items, schedules), worker.jobs.detect (alerts, compare,
rules), worker.jobs.server.hostaudit, worker.queue. Used by: worker.main, worker.scheduling,
worker.light.
"""

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Detection, HostWatch, Job, Server
from app.services import expected_items, schedules
from worker.jobs.base import JobSkipped
from worker.jobs.detect import alerts
from worker.jobs.detect.compare import Seen, compare
from worker.jobs.detect.rules import describe
from worker.jobs.server import hostaudit
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.detect")

KIND = "host_watch"
EVENTS = "events"
MAX_ERROR = 300
MAX_TITLE = 255
MAX_ITEM = 512
MAX_LOCATION = 600


def queue_due_host_watch(db: Session, *, now: datetime | None = None) -> None:
    if not hostaudit.configured():
        return
    server = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
    every = schedules.every(db, schedules.HOST_WATCH)
    if server is None or every is None:
        return
    row = db.get(HostWatch, server.id)
    if row is not None and row.checked_at and row.checked_at > (now or utcnow()) - every:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, {"server_id": server.id}, max_attempts=1)
        db.commit()


def _events(
    state: dict[str, Any], now: datetime
) -> tuple[list[Seen], dict[str, Any], list[dict[str, str]]]:
    """(what the events look saw, its baseline and memory to keep, what it couldn't read). One
    that failed keeps both as they were and is listed as unread under one name."""
    old = state.get(EVENTS) or {}
    try:
        reading = hostaudit.run_events(old.get("memory") or {})
    except hostaudit.HostAuditError as exc:
        return [], old, [{"part": EVENTS, "why": str(exc)[:MAX_ERROR]}]
    seen, kept, unread = compare(old, reading, now)
    return seen, {**kept, "memory": reading.get("memory") or {}}, unread


def run_host_watch(db: Session, job: Job, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    server = db.get(Server, int(job.payload["server_id"]))
    if server is None:
        raise JobSkipped("server no longer exists")
    row = db.get(HostWatch, server.id)
    if row is None:
        row = HostWatch(server_id=server.id, state={}, unread=[])
        db.add(row)
    row.checked_at = now
    db.commit()  # before the work: a look that breaks waits for its next turn, not 30 seconds
    try:
        reading = hostaudit.run_watch()
    except hostaudit.HostAuditError as exc:
        row.error = str(exc)[:MAX_ERROR]
        db.commit()
        return
    seen, state, unread = compare(row.state or {}, reading, now)
    more, events, unread_events = _events(row.state or {}, now)
    row.state, row.unread = {**state, EVENTS: events}, unread + unread_events
    row.error = ""
    if row.baseline_at is None and row.state["parts"]:
        row.baseline_at = now
    marks = expected_items.marked(db, expected_items.detection_scope(server.id))
    for found in filter(None, map(describe, seen + more)):
        location = found.location[:MAX_LOCATION]
        db.add(
            Detection(
                server_id=server.id,
                at=now,
                watch=found.watch,
                check_id=found.check_id,
                severity=found.severity,
                title=found.title[:MAX_TITLE],
                detail=found.detail,
                item=found.item[:MAX_ITEM],
                location=location,
                status="expected" if (found.check_id, location) in marks else "new",
            )
        )
    db.flush()
    alerts.send_due(db, server, now)
    db.commit()
    if row.unread:
        log.info("host watch couldn't read %s", [u["part"] for u in row.unread])
