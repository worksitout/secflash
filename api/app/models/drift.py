"""Tables for the hourly look at each app: app_drift (one row per app: what the last look saw, when,
and what it couldn't read) and app_changes (one row per change a look noticed: what, the old and
new value, when). Both go with their app.

Uses: app.db. Used by: worker.jobs.drift, app.services (drift, monitoring_feed), worker.maintenance.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class AppDrift(Base):
    __tablename__ = "app_drift"

    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), primary_key=True)
    # What the last look saw, per part, plus what it remembers to tell a rotating value from a
    # new one (worker.jobs.drift.compare).
    state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The parts the last look couldn't read: [{"part": "Certificate", "why": "..."}].
    unread: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)


class AppChange(Base):
    __tablename__ = "app_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    # dns, certificate, headers or scripts.
    part: Mapped[str] = mapped_column(String(16))
    # info, or medium for a change worth an alert.
    severity: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(String(255))
    old_value: Mapped[str] = mapped_column(Text, default="")
    new_value: Mapped[str] = mapped_column(Text, default="")
