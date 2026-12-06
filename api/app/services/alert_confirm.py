"""Knowing that a person dealt with an alert. An alert counts as looked at when someone opens it
or marks it seen in the dashboard, or opens its issue (looked_at, looked_by as a user id,
looked_via "dashboard" or "issue" on the alert). Marking seen over MCP never counts. Older rows
may name a channel in looked_via, from the confirm link that no longer exists.

Uses: app.models (Alert, Finding).
Used by: app.routes (alerts, issues).
"""

from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, Finding

DASHBOARD = "dashboard"
ISSUE = "issue"
# How far back an opened issue looks for alerts about it.
_ISSUE_LOOK_BACK = timedelta(days=30)


def look(db: Session, alert_ids: list[int], user_id: int, via: str = DASHBOARD) -> None:
    """A person opened these alerts or marked them seen in the dashboard."""
    if not alert_ids:
        return
    db.execute(
        update(Alert)
        .where(Alert.id.in_(alert_ids), Alert.looked_at.is_(None))
        .values(looked_at=utcnow(), looked_by=user_id, looked_via=via)
        .execution_options(synchronize_session=False)
    )


def issue_opened(db: Session, finding: Finding, user_id: int) -> bool:
    """A person opened this issue's page: the unopened alerts about it count as looked at.
    Returns whether anything changed (the caller commits)."""
    rows = db.execute(
        select(Alert.id, Alert.finding_id, Alert.finding_ids).where(
            Alert.app_id == finding.app_id,
            Alert.looked_at.is_(None),
            Alert.user_id.is_(None),
            Alert.at >= utcnow() - _ISSUE_LOOK_BACK,
        )
    )
    ids = [i for i, one, many in rows if finding.id == one or finding.id in (many or [])]
    look(db, ids, user_id, ISSUE)
    return bool(ids)
