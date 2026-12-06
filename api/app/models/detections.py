"""Tables for the host watch: host_watch (one row per watched server: the baseline the next look is
compared with, when it last looked, and what it couldn't read) and detections (one row per change a
look noticed, with whether it was marked as expected and when its alert went out). Both go with
their server.

Uses: app.db. Used by: worker.jobs.detect, app.services.detections, worker.maintenance.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class HostWatch(Base):
    __tablename__ = "host_watch"

    server_id: Mapped[int] = mapped_column(
        ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True
    )
    # What the last readable look saw, per part (worker.jobs.detect.compare); under "events",
    # the same for the events look, with what host-audit asked to be handed back ("memory").
    state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # The first look that could read anything: from then on a change is a detection.
    baseline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Why the last look got nothing at all; empty when it read the box.
    error: Mapped[str] = mapped_column(String(300), default="")
    # The parts the last look couldn't read: [{"part": "ssh_keys", "why": "..."}].
    unread: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    # Which watch saw it: "host" (files and /proc) or "log" (auth.log, wtmp, btmp).
    watch: Mapped[str] = mapped_column(String(16), default="host")
    # detect.ssh_key, detect.cron...: its SF-DET code and technique come from core.codes.
    check_id: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(255))
    # What it was and what it is now, in words. Never file content, a key, a hash of a password,
    # a log line or a user name someone typed at a login.
    detail: Mapped[str] = mapped_column(Text, default="")
    # What changed, for the row: a file's path, "user fingerprint", "address:port".
    item: Mapped[str] = mapped_column(String(512))
    # The same thing in the same state, across looks: what Mark as expected remembers.
    location: Mapped[str] = mapped_column(String(600))
    # new or expected.
    status: Mapped[str] = mapped_column(String(16), default="new")
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
