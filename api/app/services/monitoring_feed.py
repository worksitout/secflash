"""What changed, for Monitoring's Changes, Repo updates and Overview: each issue's real timeline
(finding_events), what the hourly drift check saw change on an app (app_changes, source "drift")
and what differed between two checks of a hosting account (cloud_changes, source "hosting"), over
the last 30 days, newest first, MAX_ROWS in all. Nothing is stored here. Expected and ignored
issues stay out, as do previews and the host facts a report doesn't count. A code scan that a push
started names its commit; Finding.scan_id moves on with every scan, so the push is found by when
the issue appeared.

Uses: app.models, core.codes, core.host_facts, worker.jobs.cloud (provider names).
Used by: app.routes.monitoring.
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, select
from sqlalchemy.orm import Session, defer

from app.db import utcnow
from app.models import (
    App,
    AppChange,
    CheckResult,
    CloudChange,
    Finding,
    FindingEvent,
    Project,
    Scan,
)
from core.codes import resolve
from core.host_facts import is_issue
from worker.jobs.cloud import PROVIDERS

DAYS = 30
MAX_ROWS = 500
CHANGES = {"first_seen": "new", "fixed": "fixed", "came_back": "came_back"}
HIDDEN = ("ignored", "expected", "snoozed")
CODE_SCAN = "code_scan"
PUSH_TRIGGERS = ("commit", "deploy")
PACKAGE_CHECKS = ("code.dependency", "code.exploited", "code.malicious")
SHORT_COMMIT = 7
ISSUE = "issue"
DRIFT = "drift"
HOSTING = "hosting"
PROVIDER_NAMES = {key: provider.name for key, provider in PROVIDERS.items()}


def _push_scans(db: Session, since: datetime) -> dict[int, list[Scan]]:
    """Scans a push started, by app. They can start a little before the window."""
    rows = db.scalars(
        select(Scan).where(
            Scan.trigger.in_(PUSH_TRIGGERS),
            Scan.created_at >= since - timedelta(days=1),
        )
    )
    by_app: dict[int, list[Scan]] = defaultdict(list)
    for scan in rows:
        by_app[scan.app_id].append(scan)
    return by_app


def _commits(db: Session, scan_ids: list[int]) -> dict[int, str]:
    if not scan_ids:
        return {}
    rows = db.execute(
        select(CheckResult.scan_id, CheckResult.data).where(
            CheckResult.scan_id.in_(scan_ids), CheckResult.source == CODE_SCAN
        )
    )
    return {
        scan_id: str(data.get("commit") or "")[:SHORT_COMMIT] for scan_id, data in rows if scan_id
    }


def _scan_at(scans: list[Scan], at: datetime, now: datetime) -> Scan | None:
    """The push scan running when this happened."""
    for scan in scans:
        if scan.started_at and scan.started_at <= at <= (scan.finished_at or now):
            return scan
    return None


def _row(
    event: FindingEvent, finding: Finding, app: App, project: str, push: Scan | None, commit: str
) -> dict[str, Any]:
    code = resolve(finding.check_id, finding.category)
    return {
        "id": event.id,
        "source": ISSUE,
        "finding_id": finding.id,
        "change": CHANGES[event.kind],
        "status": finding.status,
        "severity": finding.severity,
        "title": finding.title,
        "code": code.code if code else "",
        "app_id": app.id,
        "app_name": app.name,
        "project": project,
        "repo": app.repo or "",
        "at": event.at,
        "push": push is not None,
        "commit": commit,
        "package": finding.check_id in PACKAGE_CHECKS,
        "old_value": "",
        "new_value": "",
    }


def _change_row(
    source: str, change: AppChange | CloudChange, app_id: int | None, name: str, project: str
) -> dict[str, Any]:
    """A setting that changed. These aren't issues: no finding, status or code."""
    return {
        "id": change.id,
        "source": source,
        "finding_id": None,
        "change": "changed",
        "status": "",
        "severity": change.severity,
        "title": change.title,
        "code": "",
        "app_id": app_id,
        "app_name": name,
        "project": project,
        "repo": "",
        "at": change.at,
        "push": False,
        "commit": "",
        "package": False,
        "old_value": change.old_value,
        "new_value": change.new_value,
    }


def _in_scope(project_id: int | None, app_id: int | None) -> list[ColumnElement[bool]]:
    """WHERE parts keeping a query joined to App to one project, one app, or both."""
    parts: list[ColumnElement[bool]] = []
    if project_id is not None:
        parts.append(App.project_id == project_id)
    if app_id is not None:
        parts.append(App.id == app_id)
    return parts


def _drift_rows(
    db: Session, since: datetime, projects: dict[int, str], scope: list[ColumnElement[bool]]
) -> list[dict[str, Any]]:
    """What the drift check noticed on an app."""
    rows = db.execute(
        select(AppChange, App)
        .join(App, AppChange.app_id == App.id)
        .where(AppChange.at >= since, App.parent_id.is_(None), *scope)
        .order_by(AppChange.at.desc(), AppChange.id.desc())
        .limit(MAX_ROWS)
    ).all()
    return [
        _change_row(DRIFT, change, app.id, app.name, projects.get(app.project_id, ""))
        for change, app in rows
    ]


def _hosting_rows(db: Session, since: datetime) -> list[dict[str, Any]]:
    """What differed between two checks of a hosting account. It belongs to no app or project:
    the row is named after the provider."""
    rows = db.scalars(
        select(CloudChange)
        .where(CloudChange.at >= since)
        .order_by(CloudChange.at.desc(), CloudChange.id.desc())
        .limit(MAX_ROWS)
    )
    return [
        _change_row(HOSTING, change, None, PROVIDER_NAMES.get(change.provider, change.provider), "")
        for change in rows
    ]


def feed(
    db: Session, project_id: int | None = None, app_id: int | None = None
) -> list[dict[str, Any]]:
    """`project_id` and `app_id` keep it to one project's apps or one app, in the queries, so
    MAX_ROWS is counted inside that scope. A hosting account belongs to no project: its changes
    show only when nothing is picked."""
    scope = _in_scope(project_id, app_id)
    now = utcnow()
    since = now - timedelta(days=DAYS)
    # Newest first, read in batches and stopped once MAX_ROWS issues are kept: a busy month has
    # tens of thousands of events. The issue's evidence, summary and fix aren't shown here, so
    # they stay in the database (raiseload makes a later read of one fail loudly).
    heavy = (
        defer(Finding.evidence, raiseload=True),
        defer(Finding.summary, raiseload=True),
        defer(Finding.fix, raiseload=True),
    )
    result = db.execute(
        select(FindingEvent, Finding, App)
        .join(Finding, FindingEvent.finding_id == Finding.id)
        .join(App, Finding.app_id == App.id)
        .where(
            FindingEvent.at >= since,
            FindingEvent.kind.in_(CHANGES),
            Finding.status.not_in(HIDDEN),
            App.parent_id.is_(None),
            *scope,
        )
        .options(*heavy)
        .order_by(FindingEvent.at.desc(), FindingEvent.id.desc()),
        execution_options={"yield_per": 500},
    )
    kept = []
    for row in result:
        if is_issue(row[1].check_id, row[1].severity):
            kept.append(row)
            if len(kept) >= MAX_ROWS:
                break
    result.close()
    projects = {p.id: p.name for p in db.scalars(select(Project))}
    settings = _drift_rows(db, since, projects, scope)
    if not scope:
        settings += _hosting_rows(db, since)
    scans = _push_scans(db, since)
    commits = _commits(db, [s.id for group in scans.values() for s in group])
    out: list[dict[str, Any]] = []
    for event, finding, app in kept:
        is_code = finding.source == CODE_SCAN
        push = _scan_at(scans[app.id], event.at, now) if is_code else None
        commit = commits.get(push.id, "") if push else ""
        out.append(_row(event, finding, app, projects.get(app.project_id, ""), push, commit))
    # Newest first across all three; the sort is stable, so an issue stays ahead of a changed
    # setting of the same moment.
    return sorted(out + settings, key=lambda row: row["at"], reverse=True)[:MAX_ROWS]
