"""Where a queued report stands: its place in the queue and a rough wait until it is done.

One worker runs one job at a time, oldest first (worker.queue), so a queued scan is done once
every open job queued before its own last job has run. Each job's time is the median of the
last runs of the same check kind (claim to finish); a running job counts what is left of its
median. When a check of the scan, or of a scan ahead, has never finished before, there is no
estimate (None) rather than a made-up one. Follow-up jobs a check queues later (js_checks after
the page visit), retries and the heavy-job rule are not modelled: the number is an "about".
Uses: app.models (Job, Scan). Used by: app.routes.scans, app.mcptools.scans.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Scan

# How many recent runs of a check kind its median looks at, and how far back.
SAMPLE = 20
LOOKBACK = timedelta(days=60)
OPEN_JOBS = ("queued", "running")
OPEN_SCANS = ("queued", "running")


@dataclass(frozen=True)
class QueueSpot:
    # 1 = next to run: how many unfinished reports are ahead of this one, plus one.
    position: int
    # Rough seconds until this report is done; None when there is no history to go on.
    eta_seconds: int | None


def kind_medians(db: Session, kinds: set[str]) -> dict[str, float]:
    """Median seconds of the last SAMPLE finished runs of each kind (kinds without one left out)."""
    if not kinds:
        return {}
    rows = db.execute(
        select(Job.kind, Job.locked_at, Job.finished_at)
        .where(
            Job.kind.in_(sorted(kinds)),
            Job.status == "done",
            Job.locked_at.is_not(None),
            Job.finished_at.is_not(None),
            Job.finished_at >= utcnow() - LOOKBACK,
        )
        .order_by(Job.id.desc())
        .limit(SAMPLE * len(kinds) * 5)
    ).all()
    seen: dict[str, list[float]] = {}
    for kind, start, end in rows:
        took = seen.setdefault(kind, [])
        if len(took) < SAMPLE and start is not None and end is not None:
            took.append(max(0.0, (end - start).total_seconds()))
    return {k: median(v) for k, v in seen.items() if v}


def _left(job: Job, medians: dict[str, float], now: datetime) -> float | None:
    est = medians.get(job.kind)
    if est is None:
        return None
    if job.status == "running" and job.locked_at is not None:
        return max(0.0, est - (now - job.locked_at).total_seconds())
    return est


def queue_spots(db: Session, scans: list[Scan]) -> dict[int, QueueSpot]:
    """Place and estimate for each queued scan in `scans` (others are left out)."""
    queued = [s for s in scans if s.status == "queued"]
    if not queued:
        return {}
    stopping = select(Scan.id).where(Scan.status.in_(["cancelling", "cancelled"]))
    jobs = list(
        db.scalars(
            select(Job)
            .where(
                Job.status.in_(OPEN_JOBS),
                Job.scan_id.is_(None) | Job.scan_id.not_in(stopping),
            )
            .order_by(Job.id)
        )
    )
    open_scans = sorted(
        db.scalars(
            select(Scan.id).where(Scan.status.in_(OPEN_SCANS), Scan.id <= max(s.id for s in queued))
        )
    )
    medians = kind_medians(db, {j.kind for j in jobs})
    now = utcnow()
    out: dict[int, QueueSpot] = {}
    for scan in queued:
        ahead = sum(1 for sid in open_scans if sid < scan.id)
        own = [j.id for j in jobs if j.scan_id == scan.id]
        eta: int | None = None
        if own:
            total = 0.0
            for j in jobs:
                if j.id > max(own):
                    break
                left = _left(j, medians, now)
                if left is None:
                    if j.scan_id is None:
                        continue  # an unknown housekeeping job: usually seconds
                    total = -1.0
                    break
                total += left
            if total >= 0:
                eta = round(total)
        out[scan.id] = QueueSpot(position=ahead + 1, eta_seconds=eta)
    return out
