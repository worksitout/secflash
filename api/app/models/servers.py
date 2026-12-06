"""Servers: the boxes SecFlash audits (v3 Group 3), separate from apps, their audit runs and the
last Verify result of each protection and harden step (core.protections).
The box SecFlash runs on is listed automatically (is_local) and can't be removed; more can be
added by host name or IP.

Uses: app.db. Used by: app.routes.servers, worker.jobs.server.audit.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Server(Base):
    __tablename__ = "servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    # Public host name or IP the outside-in audit connects to.
    host: Mapped[str] = mapped_column(String(255), unique=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    is_local: Mapped[bool] = mapped_column(Boolean, default=False)
    # Hours between scheduled outside-in audits: 24 daily, 168 weekly, 720 monthly, 0 off.
    schedule_hours: Mapped[int] = mapped_column(Integer, default=168)
    # Minutes between Gatus checks; None: the default (core.uptime).
    uptime_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_audit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The newest machine health reading (worker.jobs.server.health), for the box SecFlash runs on.
    health: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ServerAudit(Base):
    """One audit run of a server: its status and what it found (findings in the shared shape
    from core.findings, plus the raw data the checks saw). Kept apart from app findings."""

    __tablename__ = "server_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32), default="outside")
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued/running/done/failed
    error: Mapped[str] = mapped_column(Text, default="")
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ServerProtection(Base):
    """The last Verify of one protection or harden step on one server. No row: never verified.
    verify_state is idle, queued or running while a Verify job is on the queue."""

    __tablename__ = "server_protections"
    __table_args__ = (
        UniqueConstraint("server_id", "protection_id", name="uq_server_protections_item"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    protection_id: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    detail: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verify_state: Mapped[str] = mapped_column(String(16), default="idle")
    verify_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
