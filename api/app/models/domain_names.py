"""The names SecFlash has seen under each domain, to tell a new subdomain from a known one:
watched_domains (one row per domain: when names were last read and when certificate logs last
answered) and domain_names (one row per name: first and last seen, its newest certificate, whether
it arrived as news and when an alert told about it).

Uses: app.db. Used by: app.services (domain_names, domain_names_alert, inventory_lists),
worker.jobs (new_names, attack_surface).
"""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class WatchedDomain(Base):
    __tablename__ = "watched_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # The last look at the names, whatever answered (the daily look queues on it).
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The last look in which certificate logs answered. None: the first list isn't built yet, so
    # every name is added quietly.
    certs_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DomainName(Base):
    __tablename__ = "domain_names"
    __table_args__ = (UniqueConstraint("domain", "host", name="uq_domain_names_host"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(
        ForeignKey("watched_domains.domain", ondelete="CASCADE"), index=True
    )
    host: Mapped[str] = mapped_column(String(253))
    # A wildcard certificate names it (*.host).
    wildcard: Mapped[bool] = mapped_column(Boolean, default=False)
    # certificate, subfinder or address (the app's own address).
    source: Mapped[str] = mapped_column(String(16))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # The newest certificate seen for it: when it was logged and who issued it.
    cert_logged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_issuer: Mapped[str] = mapped_column(String(200), default="")
    # True: it arrived after the first list, as news. False: on the first list, or added quietly
    # (an old certificate that certificate logs hadn't shown before).
    is_new: Mapped[bool] = mapped_column(Boolean, default=False)
    # When an alert told about it. Never told twice.
    reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
