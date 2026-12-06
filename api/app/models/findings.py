"""Tables for findings (one row per problem per location) and their timeline.

Uses: app.db. Used by: app.services.findings, app.routes.issues, worker jobs via services.
Shape matches core.findings and docs/findings-format.md.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    false,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Finding(Base):
    __tablename__ = "findings"
    # Open counts and lists per app (Home, the app list, an app's pages) read app_id + status.
    __table_args__ = (Index("ix_findings_app_status", "app_id", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    # The job kind that produced it (headers, email_dns, ...). Re-check re-runs this.
    source: Mapped[str] = mapped_column(String(32), index=True)
    check_id: Mapped[str] = mapped_column(String(128), index=True)
    category: Mapped[str] = mapped_column(String(16), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    title: Mapped[str] = mapped_column(String(512))
    location: Mapped[str] = mapped_column(String(2048), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    fix: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    ignored_reason: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Marked fixed by a person, not yet confirmed by a scan (the next run clears it or reopens).
    manual_fixed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # The one person working it (nullable; removing the person unassigns).
    assignee_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # While status is "snoozed": when it opens again by itself (app.services.snooze), and why.
    snoozed_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    snooze_reason: Mapped[str] = mapped_column(Text, default="", server_default="")
    # How sure it is true: 4 proven, 3 strong, 2 plausible, 1 weak (core.confidence), with the
    # reason in one line and what is missing for a higher level. Set on every save by a scan.
    confidence: Mapped[int] = mapped_column(SmallInteger, default=2, server_default="2", index=True)
    confidence_reason: Mapped[str] = mapped_column(Text, default="", server_default="")
    confidence_hint: Mapped[str] = mapped_column(Text, default="", server_default="")


class FindingEvent(Base):
    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    # first_seen, fixed, came_back, ignored, unignored, marked_fixed, marked_expected, reopened,
    # snoozed, woke
    kind: Mapped[str] = mapped_column(String(16))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingNote(Base):
    """A short plain-text note a person left on an issue. Untrusted text: shown as text only, never
    sent to trackers or exports. The author's removal keeps the note (user_id empties)."""

    __tablename__ = "finding_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    body: Mapped[str] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExpectedItem(Base):
    """A result someone marked as expected that isn't a findings row: server audit and Cloud
    findings are JSON lists rebuilt on each run, so the mark lives here, by what the item is. Scope
    is "server:<id>" or "cloud:<provider>"; fingerprint keeps long locations out of the index."""

    __tablename__ = "expected_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    scope: Mapped[str] = mapped_column(String(64), index=True)
    check_id: Mapped[str] = mapped_column(String(128))
    location: Mapped[str] = mapped_column(String(2048), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
