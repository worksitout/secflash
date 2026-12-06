"""Helpers for the drift check tests: a fake DNS table, an app row, one look at an app, and what
it left behind (rows, alerts, the parts it couldn't read).

Uses: app.models, worker.jobs.drift.run, worker.queue. Used by: tests/test_drift_check.py,
tests/test_drift_api.py.
"""

from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, AppChange, AppDrift, Project
from worker.jobs.drift.run import ALERT_KIND, KIND, run_drift_check
from worker.queue import enqueue

Table = dict[tuple[str, str], list[str] | None]
HOST = "shop.fakeshop.test"
DNS: Table = {
    (HOST, "A"): ["203.0.113.5"],
    (HOST, "MX"): ["mail.fakeshop.test."],
    (HOST, "TXT"): ["v=spf1 -all"],
    ("fakeshop.test", "NS"): ["ns2.dns.example.", "ns1.dns.example."],
}


def fake(table: Table) -> Callable[[str, str], list[str] | None]:
    return lambda name, rtype: table.get((name, rtype), [])


def add_app(db: Session, url: str, name: str = "shop", **over: Any) -> App:
    project = db.query(Project).first() or Project(name="Default")
    db.add(project)
    db.flush()
    host = url.split("://", 1)[1].split(":")[0] if url else None
    fields: dict[str, Any] = {"name": name, "project_id": project.id, "url": url or None}
    app = App(**{**fields, "host": host, "status": "active", **over})
    db.add(app)
    db.commit()
    return app


def look(db: Session, app: App, now: datetime | None = None) -> list[AppChange]:
    """One drift check of the app. Returns every row so far, oldest first."""
    run_drift_check(db, enqueue(db, KIND, {"app_id": app.id}), now=now)
    db.expire_all()
    return list(db.scalars(select(AppChange).where(AppChange.app_id == app.id).order_by("id")))


def alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == ALERT_KIND)))


def unread(db: Session, app: App) -> list[str]:
    return [u["part"] for u in db.get_one(AppDrift, app.id).unread]
