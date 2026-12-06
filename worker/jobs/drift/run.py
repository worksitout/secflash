"""The drift check (job drift_check, light worker, no heavy tool), hourly unless someone set another
timing on the Schedules page: one look at one app, compared with the last, one app_changes row per
change, and one alert per look when a change is notable. The first look is the baseline and stays
quiet, and so is a look after a week's gap or after the app's address changed. queue_due_drift
queues one app per pass of the light worker, the one waiting longest, so looks are spread out.
An app that app.services.app_gate keeps closed (pending, paused) gets no look.

Uses: app.models, app.services (alerts, alert_texts, app_gate, drift, schedules), worker.queue,
worker.jobs.drift (read, compare). Used by: worker.main, worker.light.
"""

import logging
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppChange, AppDrift, Job
from app.services import app_gate, drift, schedules
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from worker.jobs.drift.compare import NOTABLE, Change, compare
from worker.jobs.drift.read import read_app
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.drift")

KIND = "drift_check"
ALERT_KIND = "app_changed"
# A longer gap than this (checks were off, the app was paused) starts a new baseline.
STALE = timedelta(days=7)
MAX_IN_MESSAGE = 200


def queue_due_drift(db: Session, *, now: datetime | None = None) -> None:
    every = schedules.every(db, schedules.DRIFT)
    if every is None:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is not None:
        return
    due = (now or utcnow()) - every
    waiting_longest = db.scalars(
        drift.watched()
        .outerjoin(AppDrift, AppDrift.app_id == App.id)
        .where(AppDrift.checked_at.is_(None) | (AppDrift.checked_at <= due))
        .order_by(AppDrift.checked_at.asc().nulls_first(), App.id)
    )
    # Asked here and not only in the job: a closed app is never looked at, so it would stay
    # first in line and hold up every other app's look.
    app = next((a for a in waiting_longest if app_gate.is_open(db, a)), None)
    if app is not None:
        enqueue(db, KIND, {"app_id": app.id}, max_attempts=1)
        db.commit()


def _short(value: str) -> str:
    one_line = ", ".join(value.splitlines())
    return one_line if len(one_line) <= MAX_IN_MESSAGE else one_line[:MAX_IN_MESSAGE] + "..."


def _alert(db: Session, app: App, changes: list[Change]) -> None:
    """One alert for the look, however many notable changes it found."""
    notable = [c for c in changes if c.severity == NOTABLE]
    if not notable or ALERT_KIND not in enabled_kinds(db):
        return
    lines = [f"{c.title}. Was: {_short(c.old)}. Now: {_short(c.new)}." for c in notable]
    title, message = render(
        db,
        ALERT_KIND,
        "one" if len(notable) == 1 else "many",
        app=app.name,
        count=len(notable),
        change=notable[0].title,
        details="\n".join(lines),
    )
    create_alert(db, ALERT_KIND, title, message, app=app, severity=NOTABLE)


def run_drift_check(db: Session, job: Job, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    app = db.get(App, int(job.payload["app_id"]))
    if app is None or not drift.is_watched(app) or not app_gate.is_open(db, app):
        return  # gone, switched off, or closed since it was queued
    look = db.get(AppDrift, app.id)
    if look is None:
        look = AppDrift(app_id=app.id, state={}, unread=[])
        db.add(look)
    stale = look.checked_at is None or now - look.checked_at > STALE
    state = {} if stale or look.state.get("url") != app.url else look.state
    look.checked_at = now  # before the work: a crash waits for the next turn, not 30 s
    db.commit()
    reading = read_app(app, state.get("own", {}))
    changes, new_state = compare(state, reading, now)
    look.state = {**new_state, "url": app.url}
    look.unread = reading.unread
    for change in changes:
        db.add(
            AppChange(
                app_id=app.id,
                at=now,
                part=change.part,
                severity=change.severity,
                title=change.title,
                old_value=change.old,
                new_value=change.new,
            )
        )
    _alert(db, app, changes)
    db.commit()
    if reading.unread:
        log.info("app %s: the look couldn't read %s", app.id, [u["part"] for u in reading.unread])
