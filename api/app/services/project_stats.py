"""The numbers the Projects list shows per project: open issues by severity, the 30-day uptime of
its websites and when its newest report finished. Previews are left out, as on Home, and so are
facts about the host (core.host_facts), which are not issues.

Uses: app.models, app.services.gatus, core.host_facts, worker.jobs.uptime (endpoint_key).
Used by: app.routes.projects.
"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, Finding, Project
from app.schemas.apps import SeverityCounts
from app.schemas.projects import ProjectStats
from app.services.gatus import uptime_30d
from core.host_facts import is_issue
from worker.jobs.uptime import endpoint_key


def _open_issues(db: Session) -> dict[int, dict[str, int]]:
    rows = db.execute(
        select(App.project_id, Finding.severity, Finding.check_id, func.count())
        .join(App, App.id == Finding.app_id)
        .where(Finding.status == "open", App.parent_id.is_(None))
        .group_by(App.project_id, Finding.severity, Finding.check_id)
    )
    counts: dict[int, dict[str, int]] = {}
    for project_id, severity, check_id, n in rows:
        if is_issue(check_id, severity):
            mine = counts.setdefault(project_id, {})
            mine[severity] = mine.get(severity, 0) + n
    return counts


def project_stats(db: Session) -> list[ProjectStats]:
    apps = list(db.scalars(select(App).where(App.parent_id.is_(None))))
    issues = _open_issues(db)
    # Only apps with an address can be watched; a repo on its own has no uptime.
    uptimes = uptime_30d([endpoint_key(a.id) for a in apps if a.url])
    out = []
    for project_id in db.scalars(select(Project.id).order_by(Project.id)):
        mine = [a for a in apps if a.project_id == project_id]
        watched = [u for a in mine if (u := uptimes.get(endpoint_key(a.id))) is not None]
        reports = [a.last_scan_at for a in mine if a.last_scan_at is not None]
        count = issues.get(project_id, {})
        out.append(
            ProjectStats(
                project_id=project_id,
                open_issues=SeverityCounts(
                    critical=count.get("critical", 0),
                    medium=count.get("medium", 0),
                    info=count.get("info", 0),
                ),
                websites=sum(1 for a in mine if a.url),
                uptime_30d=sum(watched) / len(watched) if watched else None,
                last_report_at=max(reports) if reports else None,
            )
        )
    return out
