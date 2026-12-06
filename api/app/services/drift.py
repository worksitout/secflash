"""Hourly drift checks, the parts the API and the worker share: which apps get a look (active
website apps with the switch on; no previews, pending or repo-only apps), and what the Changes page
says about the looks: whether they are off, when the last one was, and what one couldn't read.

Uses: app.models, app.services.schedules. Used by: app.routes.monitoring,
app.services.schedule_board, worker.jobs.drift.run.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models import App, AppDrift
from app.services import schedules


def watched() -> Select[Any]:
    """The apps that get a look."""
    return select(App).where(
        App.status == "active",
        App.parent_id.is_(None),
        App.url.is_not(None),
        App.drift_checks.is_(True),
    )


def is_watched(app: App) -> bool:
    return bool(app.status == "active" and app.parent_id is None and app.url and app.drift_checks)


def last_look(db: Session) -> datetime | None:
    return db.scalar(select(func.max(AppDrift.checked_at)))


def status(db: Session) -> dict[str, Any]:
    looks = db.execute(
        watched().join(AppDrift, AppDrift.app_id == App.id).add_columns(AppDrift).order_by(App.name)
    ).all()
    return {
        "off": schedules.every(db, schedules.DRIFT) is None,
        "last_at": max((look.checked_at for _, look in looks if look.checked_at), default=None),
        "unread": [
            {
                "app_id": app.id,
                "app_name": app.name,
                "at": look.checked_at,
                "parts": sorted({u["part"] for u in look.unread}),
            }
            for app, look in looks
            if look.unread
        ],
    }
