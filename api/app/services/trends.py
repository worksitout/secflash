"""Trends of one app over 30, 90 or 365 days: the score of each report group and the open issues
by severity after every finished report, daily uptime from Gatus, and how long fixes took.
Scores were kept on each scan when it closed (summary.report_scores); the open counts are kept
the same way from now on (summary.open_counts), so older scans simply have no point there.

Uses: app.models, core.host_facts (facts about the host aren't issues), core.codes (group
keys), app.services.gatus, worker.jobs.uptime (endpoint name).
Used by: app.routes.trends (GET /api/apps/:id/trends), app.mcptools.apps (get_app trends).
"""

from datetime import timedelta
from statistics import mean, median
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, Scan
from app.services.gatus import uptime_days
from core.host_facts import is_issue
from worker.jobs.uptime import endpoint_key

PERIODS = (30, 90, 365)
GROUPS = ("security", "exposure", "speed", "email")
SEVERITIES = ("critical", "medium", "info")


def open_counts(db: Session, app_id: int) -> dict[str, int]:
    """Open issues by severity right now (host facts and duplicates aren't issues)."""
    counts = dict.fromkeys(SEVERITIES, 0)
    for sev, check_id in db.execute(
        select(Finding.severity, Finding.check_id).where(
            Finding.app_id == app_id, Finding.status == "open"
        )
    ):
        if is_issue(check_id, sev) and sev in counts:
            counts[sev] += 1
    return counts


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "median_days": None, "average_days": None}
    return {
        "count": len(values),
        "median_days": round(median(values), 1),
        "average_days": round(mean(values), 1),
    }


def time_to_fix(db: Session, app_id: int, days: int) -> dict[str, Any]:
    """Days from first seen to fixed for issues fixed in the last `days` days (overall and per
    severity), and the age of the oldest open critical issue. An issue that came back counts
    from its first sighting once it is fixed again."""
    now = utcnow()
    since = now - timedelta(days=days)
    by_sev: dict[str, list[float]] = {s: [] for s in SEVERITIES}
    for sev, check_id, first_seen, fixed_at in db.execute(
        select(Finding.severity, Finding.check_id, Finding.first_seen, Finding.fixed_at).where(
            Finding.app_id == app_id, Finding.status == "fixed", Finding.fixed_at >= since
        )
    ):
        if is_issue(check_id, sev) and sev in by_sev and fixed_at is not None:
            by_sev[sev].append(max(0.0, (fixed_at - first_seen).total_seconds() / 86400))
    everything = [v for vals in by_sev.values() for v in vals]
    oldest = [
        first_seen
        for check_id, first_seen in db.execute(
            select(Finding.check_id, Finding.first_seen).where(
                Finding.app_id == app_id,
                Finding.status == "open",
                Finding.severity == "critical",
            )
        )
        if is_issue(check_id, "critical")
    ]
    return {
        "overall": _stats(everything),
        "by_severity": {s: _stats(vals) for s, vals in by_sev.items()},
        "oldest_open_critical_days": (
            round((now - min(oldest)).total_seconds() / 86400, 1) if oldest else None
        ),
    }


def _reports(db: Session, app_id: int, days: int) -> list[dict[str, Any]]:
    """One point per finished report in the period that kept its scores (not re-checks)."""
    since = utcnow() - timedelta(days=days)
    out: list[dict[str, Any]] = []
    rows = db.scalars(
        select(Scan)
        .where(
            Scan.app_id == app_id,
            Scan.status == "done",
            Scan.kind != "recheck",
            Scan.finished_at >= since,
        )
        .order_by(Scan.finished_at, Scan.id)
    )
    for scan in rows:
        summary = scan.summary or {}
        stored = summary.get("report_scores") or {}
        if not stored.get("groups") or scan.finished_at is None:
            continue
        out.append(
            {
                "scan_id": scan.id,
                "at": scan.finished_at.isoformat(),
                "groups": {g: stored["groups"].get(g) for g in GROUPS},
                "overall": stored.get("overall"),
                "open": summary.get("open_counts"),
            }
        )
    return out


def app_trends(db: Session, app: App, days: int, *, with_uptime: bool = True) -> dict[str, Any]:
    """Everything the Trends section shows. `scores` and `open_issues` have one point per
    report (open_issues only the reports that kept their counts); `uptime` is per day."""
    reports = _reports(db, app.id, days)
    uptime: dict[str, Any] = (
        uptime_days(endpoint_key(app.id), days) if with_uptime else {"available": False}
    )
    return {
        "days": days,
        "reports": len(reports),
        "scores": [{"scan_id": r["scan_id"], "at": r["at"], **r["groups"]} for r in reports],
        "open_issues": [
            {"scan_id": r["scan_id"], "at": r["at"], **r["open"]} for r in reports if r["open"]
        ],
        "uptime": {
            "available": uptime.get("available", False),
            "days": uptime.get("days", []),
            "percent": uptime.get("percent"),
            "covers_days": min(days, 90),
        },
        "time_to_fix": time_to_fix(db, app.id, days),
    }


def trends_brief(db: Session, app: App, days: int = 30) -> dict[str, Any]:
    """The compact version for MCP: latest score per group and its change over the period, open
    issues now against the start of the period, median days to fix, uptime percent."""
    t = app_trends(db, app, days)
    scores = t["scores"]
    groups: dict[str, Any] = {}
    for g in GROUPS:
        vals = [p[g] for p in scores if p[g] is not None]
        groups[g] = {
            "latest": vals[-1] if vals else None,
            "change": vals[-1] - vals[0] if len(vals) > 1 else None,
        }
    opens = t["open_issues"]
    return {
        "period_days": days,
        "reports": t["reports"],
        "scores": groups,
        "open_issues": {
            "now": open_counts(db, app.id),
            "at_start": {s: opens[0][s] for s in SEVERITIES} if opens else None,
        },
        "median_days_to_fix": t["time_to_fix"]["overall"]["median_days"],
        "oldest_open_critical_days": t["time_to_fix"]["oldest_open_critical_days"],
        "uptime_percent": t["uptime"]["percent"],
    }
