"""Alerts for detections, grouped per rule per hour so a burst can't flood: every detection of one
rule (its check_id) that hasn't gone out yet makes one alert, and the next alert for that rule
waits until GROUP has passed, then carries whatever came in meanwhile. Nothing is dropped; the
Detections page has every row at once. One marked as expected never alerts. The alert's severity
is the worst of its rows, and a critical one skips quiet hours (app.services.channel_rules). The
message links to the Detections page (LINK).

Uses: app.models, app.services (alerts, alert_texts), core.codes. Used by: worker.jobs.detect.run.
"""

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Detection, Server
from app.services.alert_texts import Texts, texts
from app.services.alerts import create_alert, enabled_kinds
from core.codes import resolve

ALERT_KIND = "detection"
GROUP = timedelta(hours=1)
# A detection that couldn't go out for this long (alerts were off) no longer alerts.
PENDING = timedelta(days=1)
MAX_LINES = 10
LINK = "/monitoring/detections"
_RANK = {"critical": 2, "medium": 1, "info": 0}


def _waiting(db: Session, server: Server, now: datetime) -> dict[str, list[Detection]]:
    rows = db.scalars(
        select(Detection)
        .where(
            Detection.server_id == server.id,
            Detection.status == "new",
            Detection.alerted_at.is_(None),
            Detection.at > now - PENDING,
        )
        .order_by(Detection.id)
    )
    by_rule: dict[str, list[Detection]] = {}
    for row in rows:
        by_rule.setdefault(row.check_id, []).append(row)
    return by_rule


def _text(words: Texts, server: Server, check_id: str, rows: list[Detection]) -> tuple[str, str]:
    lines = [f"{r.title}. {r.detail}" for r in rows[:MAX_LINES]]
    if len(rows) > MAX_LINES:
        lines.append(f"And {len(rows) - MAX_LINES} more.")
    return words.render(
        ALERT_KIND,
        "one" if len(rows) == 1 else "many",
        server=server.name,
        detection=rows[0].title,
        count=len(rows),
        rule=resolve(check_id).name,
        details="\n".join(lines),
    )


def send_due(db: Session, server: Server, now: datetime) -> int:
    """Create the alerts that may go out now. Returns how many."""
    if ALERT_KIND not in enabled_kinds(db):
        return 0
    sent = 0
    words = texts(db)
    for check_id, rows in _waiting(db, server, now).items():
        last = db.scalar(
            select(func.max(Detection.alerted_at)).where(
                Detection.server_id == server.id, Detection.check_id == check_id
            )
        )
        if last is not None and now - last < GROUP:
            continue
        title, message = _text(words, server, check_id, rows)
        worst = max((r.severity for r in rows), key=lambda s: _RANK.get(s, 0))
        create_alert(db, ALERT_KIND, title, message, severity=worst, link=LINK)
        for row in rows:
            row.alerted_at = now
        sent += 1
    return sent
