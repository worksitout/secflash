"""One app's timeline over 7, 30 or 90 days, everything on the same time axis: the score after
each report, deploys and pushes (the reports a deploy hook call or a commit started), the changes
the hourly look noticed (app_changes), issues opened and fixed (finding_events) and outages from
Gatus. A lane nothing filled says so through its own flag; no data is never "all fine".
Reads stored rows and Gatus only.
Uses: app.models, app.services (gatus, trends), core.host_facts, core.codes, worker.jobs.uptime
(endpoint name). Used by: app.routes.trends (GET /api/apps/:id/timeline).
"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppChange, AppDrift, Finding, FindingEvent, Scan
from app.services.gatus import outages
from app.services.trends import SEVERITIES
from core.codes import resolve
from core.host_facts import is_issue
from worker.jobs.uptime import endpoint_key

PERIODS = (7, 30, 90)
# Scans a deploy hook call or a pushed commit started, and what the lane calls them.
STARTED_BY = {"deploy": "deploy", "commit": "push"}
ISSUE_KINDS = {"first_seen": "opened", "came_back": "opened", "fixed": "fixed"}
# The newest marks kept per lane; the page says when a lane was cut.
MAX_MARKS = 400


def _scores(db: Session, app_id: int, since: datetime) -> list[dict[str, Any]]:
    """The overall score of each finished report that kept its scores, plus the last one before
    the range, so the line starts at the left edge instead of at the first report inside it."""
    done = (Scan.app_id == app_id, Scan.status == "done", Scan.kind != "recheck")
    inside = db.scalars(
        select(Scan).where(*done, Scan.finished_at >= since).order_by(Scan.finished_at, Scan.id)
    )
    before = db.scalars(
        select(Scan)
        .where(*done, Scan.finished_at < since)
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
        .limit(20)
    )
    out: list[dict[str, Any]] = []
    for scan in [*before][::-1] + [*inside]:
        overall = ((scan.summary or {}).get("report_scores") or {}).get("overall")
        if overall is not None and scan.finished_at is not None:
            out.append({"scan_id": scan.id, "at": scan.finished_at, "overall": overall})
    earlier = [p for p in out if p["at"] < since]
    return earlier[-1:] + [p for p in out if p["at"] >= since]


def _deploys(db: Session, app_id: int, since: datetime) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(Scan)
        .where(Scan.app_id == app_id, Scan.trigger.in_(tuple(STARTED_BY)), Scan.created_at >= since)
        .order_by(Scan.created_at.desc())
        .limit(MAX_MARKS)
    )
    marks = [{"scan_id": s.id, "at": s.created_at, "kind": STARTED_BY[s.trigger]} for s in rows]
    return marks[::-1]


def _changes(db: Session, app_id: int, since: datetime) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(AppChange)
        .where(AppChange.app_id == app_id, AppChange.at >= since)
        .order_by(AppChange.at.desc())
        .limit(MAX_MARKS)
    )
    marks = [
        {"id": c.id, "at": c.at, "part": c.part, "severity": c.severity, "title": c.title}
        for c in rows
    ]
    return marks[::-1]


def _issues(db: Session, app_id: int, since: datetime) -> list[dict[str, Any]]:
    """Issues opened (first seen or back again) and fixed in the range. Facts about the host and
    passed checks aren't issues."""
    rows = db.execute(
        select(FindingEvent, Finding)
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .where(
            Finding.app_id == app_id,
            FindingEvent.at >= since,
            FindingEvent.kind.in_(tuple(ISSUE_KINDS)),
            Finding.severity.in_(SEVERITIES),
        )
        .order_by(FindingEvent.at.desc(), FindingEvent.id.desc())
        .limit(MAX_MARKS)
    )
    marks = [
        {
            "finding_id": finding.id,
            "at": event.at,
            "kind": ISSUE_KINDS[event.kind],
            "severity": finding.severity,
            "title": finding.title,
            "code": resolve(finding.check_id, finding.category).code,
        }
        for event, finding in rows
        if is_issue(finding.check_id, finding.severity)
    ]
    return marks[::-1]


def app_timeline(db: Session, app: App, days: int, *, with_uptime: bool = True) -> dict[str, Any]:
    now = utcnow()
    since = now - timedelta(days=days)
    drift = db.get(AppDrift, app.id)
    uptime: dict[str, Any] = (
        outages(endpoint_key(app.id), days)
        if with_uptime
        else {"available": False, "known": False, "outages": []}
    )
    lanes = {
        "scores": _scores(db, app.id, since),
        "deploys": _deploys(db, app.id, since),
        "changes": _changes(db, app.id, since),
        "issues": _issues(db, app.id, since),
    }
    return {
        "days": days,
        "since": since,
        "until": now,
        **lanes,
        "outages": uptime["outages"],
        # Whether each lane has a source at all: the hourly look has run, Gatus watches the app.
        "changes_checked": drift is not None and drift.checked_at is not None,
        "uptime_checked": bool(uptime["available"] and uptime["known"]),
        "cut": [name for name in ("deploys", "changes", "issues") if len(lanes[name]) >= MAX_MARKS],
    }
