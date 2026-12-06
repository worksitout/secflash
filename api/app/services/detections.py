"""Detections for the API and MCP: the rows the host watch wrote, each with its SF-DET code,
ATT&CK technique and how sure its signal is worked out on the way out, how the watch itself is
doing (so a quiet page is never read as nothing having happened while it isn't running), and Mark
as expected. A mark is kept in expected_items by what the thing is, so the worker keeps the same
thing quiet when it sees it again.

Uses: app.models, app.services (expected_items, schedules), core (cloud_mode, codes, schedules),
worker.jobs.server.hostaudit (configured). Used by: app.routes.detections, app.mcptools.threats,
app.services.schedule_board.
"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Detection, HostWatch, Server
from app.services import expected_items, schedules
from core import cloud_mode
from core.codes import Code, resolve
from core.codes.attack import technique
from core.schedules import every_words
from worker.jobs.server import hostaudit

MAX_ROWS = 500
DAYS = 30
RECENT = timedelta(days=7)
# Why the host watch isn't giving answers, for the page to say in its own words.
HOSTED, NOT_SET_UP, OFF, WAITING, FAILED = "hosted", "not_set_up", "off", "waiting", "failed"
HIGH = "high"  # how sure a detection is when its code doesn't say (core.codes.model.Code)


def _box(db: Session) -> Server | None:
    return db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))


def last_look(db: Session) -> datetime | None:
    return db.scalar(select(func.max(HostWatch.checked_at)))


def _reason(db: Session, box: Server | None, watch: HostWatch | None) -> str:
    if not cloud_mode.host_checks_allowed():
        return HOSTED
    if box is None or not hostaudit.configured():
        return NOT_SET_UP
    if schedules.every(db, schedules.HOST_WATCH) is None:
        return OFF
    if watch is None or watch.checked_at is None:
        return WAITING
    return FAILED if watch.error else ""


def state(db: Session, *, now: datetime | None = None) -> dict[str, Any]:
    box = _box(db)
    watch = db.get(HostWatch, box.id) if box else None
    reason = _reason(db, box, watch)
    recent = select(func.count(Detection.id)).where(
        Detection.status == "new", Detection.at > (now or utcnow()) - RECENT
    )
    return {
        "running": reason == "",
        "reason": reason,
        "every": every_words(schedules.minutes(db, schedules.HOST_WATCH)),
        "baseline_at": watch.baseline_at if watch else None,
        "checked_at": watch.checked_at if watch else None,
        "error": watch.error if watch else "",
        "unread": list(watch.unread) if watch else [],
        "new_last_7_days": db.scalar(recent) or 0,
    }


def techniques(code: Code) -> list[dict[str, str]]:
    found = [t for t in map(technique, code.attack) if t is not None]
    return [{"id": t.id, "name": t.name, "url": t.url} for t in found]


def _out(row: Detection, server_name: str) -> dict[str, Any]:
    code = resolve(row.check_id)
    confidence, looks_the_same = code.confidence
    return {
        "id": row.id,
        "at": row.at,
        "watch": row.watch,
        "server_id": row.server_id,
        "server_name": server_name,
        "code": code.code,
        "severity": row.severity,
        "title": row.title,
        "detail": row.detail,
        "item": row.item,
        "status": row.status,
        "techniques": techniques(code),
        "confidence": confidence or HIGH,
        "confidence_note": looks_the_same,
    }


def listing(
    db: Session, *, now: datetime | None = None, limit: int = MAX_ROWS
) -> list[dict[str, Any]]:
    """The newest detections of the last DAYS days, expected ones included."""
    rows = db.execute(
        select(Detection, Server.name)
        .join(Server, Server.id == Detection.server_id)
        .where(Detection.at > (now or utcnow()) - timedelta(days=DAYS))
        .order_by(Detection.at.desc(), Detection.id.desc())
        .limit(max(1, min(limit, MAX_ROWS)))
    )
    return [_out(row, name) for row, name in rows]


def set_expected(db: Session, row: Detection, expected: bool) -> None:
    """Mark one detection as expected, or bring it back. Every row about the same thing in the
    same state follows, and the worker reads the mark at its next look."""
    scope = expected_items.detection_scope(row.server_id)
    if expected:
        expected_items.mark(db, scope, row.check_id, row.location)
    else:
        expected_items.unmark(db, scope, row.check_id, row.location)
    db.execute(
        update(Detection)
        .where(
            Detection.server_id == row.server_id,
            Detection.check_id == row.check_id,
            Detection.location == row.location,
        )
        .values(status="expected" if expected else "new")
    )
