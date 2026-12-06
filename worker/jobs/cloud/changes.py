"""Hosting changes: after a good check, compares the watched settings it noted with the last good
check's, writes one cloud_changes row per difference (shown on Monitoring, Changes) and raises one
alert per provider per check when a change is notable, such as a firewall rule. The first check
that keeps notes is the baseline and stays quiet. A failed check never gets here.

Uses: app.models.CloudChange, app.services (alerts, alert_texts), worker.jobs.cloud.watch.
Used by: worker.jobs.cloud.run.
"""

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models import CloudChange
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from worker.jobs.cloud.watch import NOTABLE, Change, changes

ALERT_KIND = "cloud_changed"
MAX_IN_MESSAGE = 200


def _short(value: str) -> str:
    one_line = ", ".join(value.splitlines())
    return one_line if len(one_line) <= MAX_IN_MESSAGE else one_line[:MAX_IN_MESSAGE] + "..."


def _alert(db: Session, name: str, found: list[Change]) -> None:
    """One alert for the check, however many notable changes it found."""
    notable = [c for c in found if c.severity == NOTABLE]
    if not notable or ALERT_KIND not in enabled_kinds(db):
        return
    lines = [f"{c.title}. Was: {_short(c.old)}. Now: {_short(c.new)}." for c in notable]
    title, message = render(
        db,
        ALERT_KIND,
        "one" if len(notable) == 1 else "many",
        account=name,
        count=len(notable),
        change=notable[0].title,
        details="\n".join(lines),
    )
    create_alert(db, ALERT_KIND, title, message, severity=NOTABLE)


def record(
    db: Session,
    provider: str,
    name: str,
    before: dict[str, Any],
    after: dict[str, Any],
    now: datetime,
) -> None:
    """`before` and `after` are the data of the last good check and of this one."""
    found = changes(before.get("watch"), after.get("watch") or {})
    for change in found:
        db.add(
            CloudChange(
                provider=provider,
                at=now,
                severity=change.severity,
                title=change.title[:255],
                old_value=change.old,
                new_value=change.new,
            )
        )
    _alert(db, name, found)
