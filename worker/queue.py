"""Postgres job queue (no Redis): enqueue, claim with SKIP LOCKED, finish, retry, reap.

Heavy jobs (Chromium, ZAP) run one at a time: claims are serialised by an advisory lock,
and a heavy job is only claimed when no other heavy job is running. Run-last jobs (the load test)
are only claimed once every other job of their scan has ended. Jobs of a scan being cancelled are
never claimed, and a cancelled job frees the heavy slot like a finished one. A job someone waits
on (FIRST_KINDS: check_file's Opengrep part) is taken before older ones.
Uses: SQLAlchemy, app.models (Job, Scan), core.checks. Used by: worker.main, worker.housekeeping,
app.services.scans, worker.jobs.file_opengrep, tests.
"""

import socket
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from sqlalchemy import case, or_, select, text
from sqlalchemy.orm import Session, aliased

from app.db import utcnow
from app.models import Job, Scan
from core.checks import last_kinds

# Arbitrary constant key for pg_advisory_xact_lock while claiming.
_CLAIM_LOCK_KEY = 0x5EC_F1A5
STALE_AFTER = timedelta(minutes=30)
RETRY_DELAY = timedelta(minutes=1)
# check_file's Opengrep part (worker.jobs.file_opengrep): a request waits on it for seconds, so
# it is taken before older queued jobs.
FILE_OPENGREP = "file_opengrep"
FIRST_KINDS = frozenset({FILE_OPENGREP})


def worker_id() -> str:
    return f"{socket.gethostname()}"[:64]


def enqueue(
    db: Session,
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    scan_id: int | None = None,
    heavy: bool = False,
    max_attempts: int = 2,
) -> Job:
    job = Job(
        kind=kind,
        payload=payload or {},
        scan_id=scan_id,
        heavy=heavy,
        max_attempts=max_attempts,
        run_after=utcnow(),
    )
    db.add(job)
    db.flush()
    return job


def claim(
    db: Session,
    who: str | None = None,
    *,
    kinds: Iterable[str] | None = None,
    skip: Iterable[str] = (),
) -> Job | None:
    """Take the oldest runnable job (one of FIRST_KINDS before the rest) and mark it running.
    Commits. kinds limits it to those job kinds (the light worker), so a busy heavy slot never
    holds them up; skip leaves those kinds to another worker (the main worker, while the light
    worker runs)."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CLAIM_LOCK_KEY})
    heavy_running = db.scalar(
        select(Job.id).where(Job.heavy.is_(True), Job.status == "running").limit(1)
    )
    # A run-last job (the load test) waits while any other job of its scan is queued or running,
    # retries and follow-ups queued later (js_checks, re_static...) included.
    other = aliased(Job)
    others_open = (
        select(other.id)
        .where(
            other.scan_id == Job.scan_id,
            other.id != Job.id,
            other.status.in_(["queued", "running"]),
            other.kind.not_in(sorted(last_kinds())),
        )
        .exists()
    )
    stopping = (
        select(Scan.id)
        .where(Scan.id == Job.scan_id, Scan.status.in_(["cancelling", "cancelled"]))
        .exists()
    )
    q = (
        select(Job)
        .where(
            Job.status == "queued",
            Job.run_after <= utcnow(),
            or_(Job.kind.not_in(sorted(last_kinds())), Job.scan_id.is_(None), ~others_open),
            ~stopping,
        )
        .order_by(case((Job.kind.in_(sorted(FIRST_KINDS)), 0), else_=1), Job.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if heavy_running is not None:
        q = q.where(Job.heavy.is_(False))
    if kinds is not None:
        q = q.where(Job.kind.in_(sorted(kinds)))
    if skip := sorted(skip):
        q = q.where(Job.kind.not_in(skip))
    job = db.scalars(q).first()
    if job is None:
        db.commit()
        return None
    job.status = "running"
    job.attempts += 1
    job.locked_at = utcnow()
    job.locked_by = who or worker_id()
    db.commit()
    return job


def finish(db: Session, job: Job) -> None:
    job.status = "done"
    job.finished_at = utcnow()
    job.last_error = ""
    db.commit()


def cancel(db: Session, job: Job) -> None:
    """The job was stopped because its scan was cancelled: never retried. Commits."""
    job.status = "cancelled"
    job.finished_at = utcnow()
    job.locked_at = None
    job.last_error = "cancelled"
    db.commit()


def fail(db: Session, job: Job, error: str) -> None:
    """Retry later if attempts are left, otherwise mark failed. Commits."""
    job.last_error = error[:4000]
    if job.attempts < job.max_attempts:
        job.status = "queued"
        job.run_after = utcnow() + RETRY_DELAY
        job.locked_at = None
    else:
        job.status = "failed"
        job.finished_at = utcnow()
    db.commit()


def reap_stale(
    db: Session, *, mine: str | None = None, kinds: Iterable[str] | None = None
) -> list[Job]:
    """Put jobs back whose worker died mid-run. Two ways to know, never mixed:
    - with `mine` (a worker starting): the jobs that worker held, since it can't still be
      running them, and only those. kinds keeps it to the job kinds that worker takes (the
      light worker), which matters where two workers share a name (no Docker). Another
      worker's job is left alone however long it has run: locked_at is when it was claimed,
      nothing moves it while the job runs, and a ZAP or code scan runs longer than STALE_AFTER.
    - without (the main worker's housekeeping, between its own jobs): any job running past
      STALE_AFTER. This is what recovers a worker that never comes back under its old name (a
      recreated container). The main worker runs one job at a time and looks only between
      jobs, so it can't take back its own; what it finds past the time is the light worker's
      short jobs or a dead worker's.
    A job out of attempts is failed instead, so one that kills the worker (an OOM) can't loop
    forever and block the heavy slot. Returns the reaped jobs. Commits."""
    stale = Job.locked_at < utcnow() - STALE_AFTER if mine is None else Job.locked_by == mine
    q = select(Job).where(Job.status == "running", stale)
    if kinds is not None:
        q = q.where(Job.kind.in_(sorted(kinds)))
    jobs = list(db.scalars(q.with_for_update()))
    stopping = set(
        db.scalars(
            select(Scan.id).where(
                Scan.id.in_({j.scan_id for j in jobs if j.scan_id}),
                Scan.status.in_(["cancelling", "cancelled"]),
            )
        )
    )
    for job in jobs:
        job.locked_at = None
        job.locked_by = ""
        if job.scan_id in stopping:  # its scan was cancelled meanwhile: don't run it again
            job.status = "cancelled"
            job.finished_at = utcnow()
            job.last_error = "cancelled"
        elif job.attempts < job.max_attempts:
            job.status = "queued"
        else:
            job.status = "failed"
            job.finished_at = utcnow()
            job.last_error = "the worker stopped while running this check (out of memory?)"
    db.commit()
    return jobs
