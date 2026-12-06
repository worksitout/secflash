"""Snooze: hide an open issue until a date, then open it again by itself. A snoozed issue is
hidden like an ignored one (status "snoozed"; lists, scores, counts, alerts and Next steps ask for
open ones), but nothing is closed for it: its GitHub, Linear or Jira issue stays open and a
PagerDuty incident about it stays open. It opens again when the date comes (wake_due, run by the
worker's housekeeping) or at once when a scan sees it at a higher severity (wake, called by
record_results, which then alerts as for any issue that got worse). Uptime issues can't be
snoozed: they close by themselves, and hidden they would silence the next "app is down" alert.

Uses: app.models (Finding, FindingEvent), app.services.events. Used by: app.services (issue_status,
findings), app.mcptools.issues, worker.housekeeping.
"""

from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Finding, FindingEvent
from app.services.events import log_event

MAX_DAYS = 366
REASON_MAX = 500


def refusal(f: Finding, until: date) -> str | None:
    """Why this issue can't be snoozed until that day, or None when it can."""
    today = utcnow().date()
    if until <= today:
        return "pick a day after today"
    if until > today + timedelta(days=MAX_DAYS):
        return "snooze for a year at most"
    if f.status not in ("open", "snoozed"):
        return f"only open issues can be snoozed; this one is {f.status}"
    if f.source == "uptime":
        return "uptime issues close by themselves"
    return None


def apply(f: Finding, until: date, reason: str) -> None:
    f.status = "snoozed"
    f.snoozed_until = datetime(until.year, until.month, until.day, tzinfo=UTC)
    f.snooze_reason = reason.strip()[:REASON_MAX]


def clear(f: Finding) -> None:
    """Forget the date and reason (the issue is leaving the snoozed state)."""
    f.snoozed_until = None
    f.snooze_reason = ""


def wake(db: Session, f: Finding, at: datetime) -> None:
    """Open a snoozed issue again, on its timeline as "woke"."""
    f.status = "open"
    clear(f)
    db.add(FindingEvent(finding_id=f.id, kind="woke", at=at))


def wake_due(db: Session) -> int:
    """Open the snoozed issues whose day has come. Returns how many."""
    now = utcnow()
    due = list(
        db.scalars(select(Finding).where(Finding.status == "snoozed", Finding.snoozed_until <= now))
    )
    for f in due:
        wake(db, f, now)
    if due:
        apps = {f.app_id for f in due}
        msg = due[0].title if len(due) == 1 else f"{len(due)} snoozed issues"
        log_event(
            db,
            "issue_woke",
            f"{msg} open again",
            app_id=apps.pop() if len(apps) == 1 else None,
            data={"finding_ids": [f.id for f in due]},
        )
    return len(due)
