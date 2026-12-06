"""Suspension: the hosting service can switch an install off (a failed payment, abuse) and on
again through the management API. While suspended nothing may check or watch an app
(app.services.app_gate), the workers stand still, and the API answers every request with one
plain message (app.main). The state is a settings row, so it survives a restart.

Uses: app.models, app.services (settings, scans), core.cloud_mode. Used by: app.main,
app.routes.manage, app.services.app_gate, worker.scheduling (so both workers), worker.jobs.uptime.
"""

import json
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import Job, Scan
from app.services.settings import get_setting, set_setting
from core import cloud_mode

KEY = "suspended"
MESSAGE = "This SecFlash is suspended."
REASON_CAP = 200


def state(db: Session) -> dict[str, Any] | None:
    """{"at": ISO time, "reason": what the hosting service gave} while suspended, else None.
    Only an install with the management API can be suspended, or resumed."""
    raw = get_setting(db, KEY) if cloud_mode.management_api_on() else ""
    if not raw:
        return None
    try:
        found = json.loads(raw)
    except json.JSONDecodeError:
        found = None
    return found if isinstance(found, dict) else {"at": "", "reason": ""}  # unreadable: still off


def is_suspended(db: Session) -> bool:
    return state(db) is not None


def is_suspended_now() -> bool:
    """For callers without a session (the API's middleware). Asked only with the management API
    on, so a self-hosted install never pays a query for it."""
    if not cloud_mode.management_api_on():
        return False
    with get_sessionmaker()() as db:
        return is_suspended(db)


def suspend(db: Session, reason: str = "") -> None:
    """Switch the install off: running reports are cancelled and everything queued is dropped,
    alert deliveries too, so nothing goes out now or all at once after a resume."""
    from app.services.scans import LIVE, cancel_scan  # scans asks app_gate, which asks here

    if not is_suspended(db):
        payload = {"at": utcnow().isoformat(), "reason": reason.strip()[:REASON_CAP]}
        set_setting(db, KEY, json.dumps(payload), secret=False)
    for scan in db.scalars(select(Scan).where(Scan.status.in_(LIVE))):
        cancel_scan(db, scan, actor="system")
    db.execute(
        update(Job)
        .where(Job.status == "queued")
        .values(status="cancelled", finished_at=utcnow(), last_error="install suspended")
    )
    db.flush()


def resume(db: Session) -> None:
    set_setting(db, KEY, "", secret=False)
