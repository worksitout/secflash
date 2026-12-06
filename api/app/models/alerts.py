"""Tables for the alert feed (what fired, for which app, how bad, how delivery went, who looked
at it and how often it was sent again), the rule each alert channel follows (which apps, kinds
and severities it gets, quiet hours, a rate limit), the alerts a channel is holding back to send
later as one bundle, and the "still open" reminders an issue got.

Uses: app.db. Used by: app.services (alerts, channel_rules, alert_confirm, alert_tests,
alert_followup), worker.jobs.deliver, app.routes.alerts.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    app_id: Mapped[int | None] = mapped_column(
        ForeignKey("apps.id", ondelete="CASCADE"), nullable=True, index=True
    )
    finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    # Every issue the alert is about: finding_id alone, or all of a grouped alert's. Its
    # PagerDuty incident resolves once none of them is open (app.services.pages).
    finding_ids: Mapped[list[int]] = mapped_column(JSON, default=list, server_default="[]")
    # Set for an alert meant for one person (issue_assigned): only they see it in the feed, and it
    # is never delivered to a channel. None: an install-wide alert.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # app_down, app_up, ssl_expiring, domain_expiring, new_script, new_leak,
    # issue_came_back, new_critical, test
    kind: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(512))
    message: Mapped[str] = mapped_column(Text, default="")
    # critical, medium or info when the alert is about issues; None when it has no severity
    # (score dropped, MCP approval, test). A channel's severity floor reads it.
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # The dashboard page its message links to, as a path ("/monitoring/threats"). None: its
    # issue's page, else the Alerts page (worker.jobs.deliver).
    link: Mapped[str | None] = mapped_column(String(255), nullable=True)
    seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # How often this alert fired: the same kind about the same thing within a day is counted
    # here, not added as a new row or sent again (app.services.alerts). last_seen_at: the
    # newest repeat; None while it fired once.
    repeats: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # {"email": "sent" | "off" | "held" | "skipped" | "error: ...", "webhook": ...}; PagerDuty
    # goes on from "sent" to "resolving" and "resolved".
    delivery: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # When its first message went out on any channel. None: nothing was sent (or it is from
    # before follow-ups existed), so it is never sent again and starts no reminder.
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # A person dealt with it (app.services.alert_confirm): when, who (a user id) and how:
    # "dashboard" or "issue". Older rows may name a channel (a confirm link that is gone now).
    # Marking seen over MCP never sets this.
    looked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    looked_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    looked_via: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # How often it was sent again because nobody looked (app.services.alert_followup), and when.
    resends: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    resent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ChannelRule(Base):
    """What one alert channel gets. No row means the default: every app, every kind that is on,
    any severity, no quiet hours, no rate limit (how alerts worked before rules existed)."""

    __tablename__ = "channel_rules"

    channel: Mapped[str] = mapped_column(String(16), primary_key=True)
    all_apps: Mapped[bool] = mapped_column(Boolean, default=True)
    # The picked apps when all_apps is off. Alerts not about one app always pass.
    app_ids: Mapped[list[int]] = mapped_column(JSON, default=list)
    # The kinds this channel gets; None: every kind that is on in the master switches.
    kinds: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    # None: any severity; "medium": medium and critical; "critical": critical only.
    min_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # "HH:MM" in quiet_tz (None: the server's time zone); both None: no quiet hours.
    quiet_start: Mapped[str | None] = mapped_column(String(5), nullable=True)
    quiet_end: Mapped[str | None] = mapped_column(String(5), nullable=True)
    quiet_tz: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # At most one message per this many minutes; 0: no limit.
    rate_minutes: Mapped[int] = mapped_column(Integer, default=0)
    # The last message this channel sent (an alert or a bundle), for the rate limit.
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class AlertHold(Base):
    """An alert a channel held back (quiet hours or the rate limit). The worker sends a
    channel's holds as one message once the channel may send again."""

    __tablename__ = "alert_holds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel: Mapped[str] = mapped_column(String(16), index=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    # "quiet", "rate", or "cap": over the channel's daily cap for its kind, kept for the day's
    # closing summary (release_at: the end of that day).
    reason: Mapped[str] = mapped_column(String(8))
    held_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # When it was expected to go out when it was held (shown in the dashboard; the worker
    # re-reads the rule, so a changed rule frees it sooner or later).
    release_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IssueReminder(Base):
    """The "still open" reminders one issue got: how many, and when the last one was made."""

    __tablename__ = "issue_reminders"

    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
