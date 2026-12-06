"""Hosting integrations: cloud_checks (the newest result of each provider's check, one row per
provider: its status, the findings in the shared shape and what it read; a failed check keeps the
last good findings) and cloud_changes (one row per watched setting that differed between two
checks: what, the value before and now, when).

Uses: app.db. Used by: worker.jobs.cloud (run, changes), app.routes.cloud,
app.services.monitoring_feed, app.mcptools.servers, worker.maintenance.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class CloudCheck(Base):
    __tablename__ = "cloud_checks"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # running/done/failed
    error: Mapped[str] = mapped_column(Text, default="")
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CloudChange(Base):
    __tablename__ = "cloud_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    # info, or medium for a change worth an alert.
    severity: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(String(255))
    old_value: Mapped[str] = mapped_column(Text, default="")
    new_value: Mapped[str] = mapped_column(Text, default="")
