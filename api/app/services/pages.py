"""PagerDuty incidents that close by themselves. The rule: an incident an alert opened about issues
is resolved once none of those issues is open any more (fixed by a scan, or marked fixed, ignored
or expected by a person). A snoozed issue isn't closed: its incident stays open. A grouped alert
waits for all of its issues. Down alerts aren't handled
here: their back-up alert resolves them (worker.jobs.deliver). The resolve itself is a queued job.

Uses: app.models (Alert, Finding), app.services.settings, worker.queue.
Used by: app.services (findings, issue_status), app.mcptools.issues, worker.jobs.deliver.
"""

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Finding
from app.services.settings import is_set

KIND = "pagerduty_resolve"
CHANNEL = "pagerduty"
# An alert's delivery state on the PagerDuty channel, after "sent".
RESOLVING, RESOLVED = "resolving", "resolved"
# Resolved by their own back-up alert, with the app's or server's key.
DOWN_KINDS = ("app_down", "app_up", "server_down", "server_up")


def _open_pages(db: Session) -> list[Alert]:
    """Alerts that opened an incident nothing has resolved yet. Only critical alerts page."""
    return list(
        db.scalars(
            select(Alert).where(
                Alert.severity == "critical",
                Alert.kind.not_in(DOWN_KINDS),
                Alert.delivery[CHANNEL].as_string() == "sent",
            )
        )
    )


def queue_resolves(db: Session, closed: Iterable[Finding]) -> None:
    """Call with issues that just stopped being open: queues a resolve for each incident whose
    issues are now all closed."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    ids = {f.id for f in closed}
    if not ids or not is_set(db, "pagerduty_key"):
        return
    for alert in _open_pages(db):
        about = set(alert.finding_ids)
        if not about & ids:
            continue
        still_open = db.scalar(
            select(Finding.id)
            .where(Finding.id.in_(about), Finding.status.in_(("open", "snoozed")))
            .limit(1)
        )
        if still_open is None:
            alert.delivery = {**alert.delivery, CHANNEL: RESOLVING}
            enqueue(db, KIND, {"alert_id": alert.id}, max_attempts=3)
