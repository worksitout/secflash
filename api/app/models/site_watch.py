"""Tables for the site content watch: site_watch (one row per app: when it was last looked at and
what the look could and couldn't do), site_watch_pages (one row per watched page: the baseline it
is compared with and what the last look saw, as hashes, hosts, counts and the title, never the
page's text) and listed_hosts (the host names of the downloaded list of malware addresses). The
first two go with their app.

Uses: app.db. Used by: worker.jobs.site_watch, app.services.site_watch.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class SiteWatch(Base):
    __tablename__ = "site_watch"

    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), primary_key=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # {"url": the app's address at the last look, "pages": how many were read, "unread": how
    # many weren't, "list": "ok", "listed", "unread" or "none" (no list set up)}.
    state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class SiteWatchPage(Base):
    __tablename__ = "site_watch_pages"
    __table_args__ = (UniqueConstraint("app_id", "url", name="uq_site_watch_pages_app_url"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048))
    # What the page is compared with, and what the last look saw (worker.jobs.site_watch.page,
    # PageFacts.state). "This change is ours" copies seen over baseline.
    baseline: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    seen: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ListedHost(Base):
    __tablename__ = "listed_hosts"

    host: Mapped[str] = mapped_column(String(255), primary_key=True)
