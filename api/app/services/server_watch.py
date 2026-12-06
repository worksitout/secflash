"""The updates and backup watch as the Server page, the worker and MCP read it: what the last look
saw on the box SecFlash runs on, how old the last good backup may be before it alerts, and the
record of the last restore test someone ran by hand.

Stored in server_protections, on rows no protection uses: "server_watch" (evidence is the watch's
state, verified_at its last look) and "restore_test" (evidence: when, and the user's ID). The
hours for the backup alert are the setting backup_alert_hours (0 is off, empty is the default).
Other servers have nothing here: none of this can be read from outside.
Uses: app.models (Server, ServerProtection), app.services (events, newer_images, schedules,
settings). Used by: app.routes.server_watch, app.mcptools.servers, worker.jobs.server.watch.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Server, ServerProtection, User
from app.services import newer_images, schedules
from app.services.events import log_event
from app.services.settings import get_setting, set_setting

WATCH_ROW = "server_watch"
RESTORE_ROW = "restore_test"
BACKUP_HOURS_KEY = "backup_alert_hours"
BACKUP_HOURS_DEFAULT = 36
BACKUP_HOURS_CHOICES = (24, 36, 48, 72, 168)  # and 0: off
HOURS_LABEL = {24: "24 hours", 36: "36 hours", 48: "2 days", 72: "3 days", 168: "7 days", 0: "Off"}


class WatchInvalid(ValueError):
    """A value the watch can't take; the message says what it can."""


def backup_hours(db: Session) -> int:
    """Hours the last good backup may be old before it alerts; 0 when that alert is off."""
    raw = get_setting(db, BACKUP_HOURS_KEY)
    if raw.isdecimal() and (int(raw) == 0 or int(raw) in BACKUP_HOURS_CHOICES):
        return int(raw)
    return BACKUP_HOURS_DEFAULT


def save_backup_hours(db: Session, hours: int) -> None:
    if hours != 0 and hours not in BACKUP_HOURS_CHOICES:
        picks = ", ".join(str(h) for h in BACKUP_HOURS_CHOICES)
        raise WatchInvalid(f"Pick one of {picks} hours, or 0 for off.")
    set_setting(db, BACKUP_HOURS_KEY, str(hours))


def row(db: Session, server_id: int, key: str, *, create: bool = False) -> ServerProtection | None:
    found = db.scalar(
        select(ServerProtection).where(
            ServerProtection.server_id == server_id, ServerProtection.protection_id == key
        )
    )
    if found is None and create:
        found = ServerProtection(server_id=server_id, protection_id=key, evidence={})
        db.add(found)
        db.flush()
    return found


def last_look(db: Session) -> datetime | None:
    """When the watch last looked, for the Schedules page."""
    return db.scalar(
        select(ServerProtection.verified_at)
        .where(ServerProtection.protection_id == WATCH_ROW)
        .order_by(ServerProtection.verified_at.desc())
        .limit(1)
    )


def record_restore_test(db: Session, server: Server, user: User) -> dict[str, Any]:
    """Someone ran the restore test by hand and says so: keep the date and who (by ID)."""
    if not server.is_local:
        raise WatchInvalid("Backups only exist on the box SecFlash runs on.")
    found = row(db, server.id, RESTORE_ROW, create=True)
    assert found is not None
    now = utcnow()
    found.evidence = {"at": now.isoformat(), "user_id": user.id}
    found.verified_at = now
    db.flush()
    log_event(db, "restore_test_recorded", f"Restore test recorded on {server.name}", user=user)
    return dict(found.evidence)


def _when(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _part(state: dict[str, Any], name: str) -> dict[str, Any]:
    part = state.get(name)
    return part if isinstance(part, dict) else {}


def _updates(state: dict[str, Any]) -> dict[str, Any] | None:
    if not state.get("checked_at"):
        return None
    auto, run = _part(state, "auto"), _part(state, "last_run")
    pending, reboot = _part(state, "pending"), _part(state, "reboot")
    alerted = set(state.get("alerted") or [])
    return {
        "auto": auto.get("status") or "unknown",
        "last_run_at": _when(run.get("at")),
        "last_run_stale": bool(run.get("stale")),
        "pending_readable": bool(pending.get("readable")),
        "pending_note": str(pending.get("why") or ""),
        "waiting": int(pending.get("count") or 0),
        "packages": [str(p) for p in pending.get("packages") or []][:20],
        "oldest_since": _when(pending.get("oldest_since")),
        "waiting_too_long": "updates_waiting" in alerted,
        "reboot_needed": reboot.get("needed") is True,
        "reboot_since": _when(reboot.get("since")),
        "reboot_too_long": "reboot_waiting" in alerted,
    }


def _backup(db: Session, server: Server, state: dict[str, Any]) -> dict[str, Any]:
    seen = _part(state, "backup")
    last = _when(seen.get("last_ok"))
    if last is None and not state.get("checked_at"):
        # Before the watch's first look: what the last Verify of the backups row read.
        verified = row(db, server.id, "backups")
        last = _when((verified.evidence or {}).get("last_ok")) if verified else None
    hours = backup_hours(db)
    return {
        "last_ok": last,
        "known": bool(seen.get("had")) or last is not None,
        "old": bool(seen.get("old")),
        "missing": bool(seen.get("missing")),
        "alert_hours": hours,
        "choices": [{"hours": h, "label": HOURS_LABEL[h]} for h in (*BACKUP_HOURS_CHOICES, 0)],
    }


def overview(db: Session, server: Server) -> dict[str, Any] | None:
    """Everything the Server page shows from the watch, or None for a server that isn't the box
    SecFlash runs on."""
    if not server.is_local:
        return None
    watch = row(db, server.id, WATCH_ROW)
    state = dict(watch.evidence or {}) if watch else {}
    restore = row(db, server.id, RESTORE_ROW)
    test = dict(restore.evidence or {}) if restore else {}
    return {
        "checked_at": watch.verified_at if watch else None,
        "error": str(state.get("error") or ""),
        "timer_off": schedules.every(db, schedules.SERVER_WATCH) is None,
        "updates": _updates(state),
        "backup": _backup(db, server, state),
        "restore_test": (
            {"at": _when(test.get("at")), "user_id": test.get("user_id")}
            if _when(test.get("at"))
            else None
        ),
        "images": newer_images.listed(db, server),
    }


def summary(db: Session, server: Server) -> dict[str, Any] | None:
    """The same for MCP (read only), with times as text."""
    out = overview(db, server)
    if out is None:
        return None

    def text(value: Any) -> Any:
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, dict):
            return {k: text(v) for k, v in value.items() if k != "choices"}
        if isinstance(value, list):
            return [text(v) for v in value]
        return value

    return dict(text(out))
