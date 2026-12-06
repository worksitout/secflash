"""The metrics page for Prometheus: gauges only, worked out from the database each time it is
read, so every API worker gives the same answer and nothing is counted in memory. Scores per app
and area (as of its last finished report), open issues per app and severity, whether each app is
up, jobs waiting or running, and when the last report finished. Labels carry an app's id and
name, never an address, a person or a secret.

Uses: prometheus_client, app.models (App, Finding, Job, Scan). Used by: app.routes.metrics.
"""

from prometheus_client import CollectorRegistry, Gauge, generate_latest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, Finding, Job, Scan

AREAS = ("security", "email", "re_exposure", "speed")
SEVERITIES = ("critical", "medium", "info")
QUEUE_STATES = ("queued", "running")
APP = ("app_id", "app")


def _open_issues(db: Session) -> dict[tuple[int, str], int]:
    rows = db.execute(
        select(Finding.app_id, Finding.severity, func.count())
        .where(Finding.status == "open")
        .group_by(Finding.app_id, Finding.severity)
    )
    return {(app_id, severity): n for app_id, severity, n in rows}


def _down(db: Session) -> set[int]:
    """Apps with an open "site is down" issue: uptime checks open it and close it."""
    rows = db.scalars(
        select(Finding.app_id).where(Finding.check_id == "uptime.down", Finding.status == "open")
    )
    return set(rows)


def _queue(db: Session) -> dict[str, int]:
    rows = db.execute(
        select(Job.status, func.count()).where(Job.status.in_(QUEUE_STATES)).group_by(Job.status)
    )
    return {status: n for status, n in rows}


def render(db: Session) -> bytes:
    registry = CollectorRegistry()
    score = Gauge(
        "secflash_app_score",
        "Score of one area of an app after its last finished report, 0 to 100.",
        [*APP, "group"],
        registry=registry,
    )
    issues = Gauge(
        "secflash_open_issues", "Open issues of an app.", [*APP, "severity"], registry=registry
    )
    up = Gauge(
        "secflash_app_up",
        "0 while the app's down issue is open, else 1.",
        list(APP),
        registry=registry,
    )
    jobs = Gauge("secflash_queue_jobs", "Jobs in the queue.", ["status"], registry=registry)

    counts, down = _open_issues(db), _down(db)
    apps = db.execute(
        select(App.id, App.name, App.url, App.score_snapshot)
        .where(App.status == "active", App.parent_id.is_(None))
        .order_by(App.id)
    )
    for app_id, name, url, scores in apps:
        who = (str(app_id), name)
        for area in AREAS:
            value = (scores or {}).get(area)
            if isinstance(value, int):
                score.labels(*who, area).set(value)
        for severity in SEVERITIES:
            issues.labels(*who, severity).set(counts.get((app_id, severity), 0))
        if url:  # a repo-only app has no site to be up
            up.labels(*who).set(0 if app_id in down else 1)
    queue = _queue(db)
    for status in QUEUE_STATES:
        jobs.labels(status).set(queue.get(status, 0))
    finished = db.scalar(select(func.max(Scan.finished_at)).where(Scan.status == "done"))
    if finished is not None:  # a gauge with no labels would say 0 before the first report
        Gauge(
            "secflash_last_report_finished_timestamp_seconds",
            "When the newest finished report ended, as Unix time.",
            registry=registry,
        ).set(finished.timestamp())
    return generate_latest(registry)
