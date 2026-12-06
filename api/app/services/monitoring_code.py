"""What Monitoring's Overview shows per app with code: when its code was last scanned, its open
code issues by severity and how many open advisories its packages carry. Counted in three grouped
queries for every app in the scope at once. An app has code when a repo is linked or a code scan
ever ran on it (an uploaded zip); previews are left out, they share their parent's repo.

Uses: app.models, app.services.threats (OPEN), core.host_facts.
Used by: app.routes.monitoring.
"""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, ThreatMatch
from app.services.threats import OPEN
from core.host_facts import is_issue

CODE_SCAN = "code_scan"
SBOM = "app_sbom"  # a match on a package the code declares


def code_watch(
    db: Session, project_id: int | None = None, app_id: int | None = None
) -> list[dict[str, Any]]:
    q = select(App).where(App.parent_id.is_(None)).order_by(App.name)
    if project_id is not None:
        q = q.where(App.project_id == project_id)
    if app_id is not None:
        q = q.where(App.id == app_id)
    apps = list(db.scalars(q))
    ids = [a.id for a in apps]
    if not ids:
        return []
    scanned = {
        row[0]: row[1]
        for row in db.execute(
            select(CheckResult.app_id, func.max(CheckResult.at))
            .where(CheckResult.source == CODE_SCAN, CheckResult.app_id.in_(ids))
            .group_by(CheckResult.app_id)
        )
    }
    issues: dict[int, dict[str, int]] = {}
    for found_in, severity, check_id, n in db.execute(
        select(Finding.app_id, Finding.severity, Finding.check_id, func.count())
        .where(Finding.app_id.in_(ids), Finding.source == CODE_SCAN, Finding.status == "open")
        .group_by(Finding.app_id, Finding.severity, Finding.check_id)
    ):
        counts = issues.setdefault(found_in, {"critical": 0, "medium": 0, "info": 0})
        if severity in counts and is_issue(check_id, severity):
            counts[severity] += n
    advisories = {
        row[0]: row[1]
        for row in db.execute(
            select(ThreatMatch.source_id, func.count(ThreatMatch.threat_id.distinct()))
            .where(
                ThreatMatch.source_type == SBOM,
                ThreatMatch.source_id.in_(ids),
                ThreatMatch.state.in_(OPEN),
            )
            .group_by(ThreatMatch.source_id)
        )
    }
    return [
        {
            "app_id": app.id,
            "last_scan_at": scanned.get(app.id),
            "open_issues": issues.get(app.id, {"critical": 0, "medium": 0, "info": 0}),
            "advisories": advisories.get(app.id, 0),
        }
        for app in apps
        if app.repo or app.id in scanned
    ]
