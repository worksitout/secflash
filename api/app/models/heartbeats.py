"""Heartbeats: things with no web address (a nightly backup, a cron job, a queue worker) that call
SecFlash each time they run. One row per heartbeat: its project (and an app or server it is
about, if any), how often a ping is due and how much grace it gets, the hash of its ping token
(never the token), when the last pings came, and whether a missed ping was already told.

Uses: app.db. Used by: app.services.heartbeats, worker.jobs.heartbeats, app.mcptools.apps.
"""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Heartbeat(Base):
    __tablename__ = "heartbeats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    app_id: Mapped[int | None] = mapped_column(
        ForeignKey("apps.id", ondelete="SET NULL"), nullable=True
    )
    server_id: Mapped[int | None] = mapped_column(
        ForeignKey("servers.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(120))
    # A ping is due this many minutes after the last one; after the grace too, it is down.
    every_minutes: Mapped[int] = mapped_column(Integer)
    grace_minutes: Mapped[int] = mapped_column(Integer)
    paused: Mapped[bool] = mapped_column(Boolean, default=False)
    # SHA-256 of the ping token, hex. The token itself is shown once and never stored.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Set on resume: pings before it don't count, so a resumed heartbeat waits for a new one.
    resumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ping_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_start_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_fail_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Seconds from a start ping to the success ping that followed it.
    last_duration_s: Mapped[float | None] = mapped_column(Float, nullable=True)
    pings: Mapped[int] = mapped_column(Integer, default=0)
    # Told as down (worker.jobs.heartbeats): set with the alert, cleared by the "back" alert.
    down_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
