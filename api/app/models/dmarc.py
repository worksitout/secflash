"""DMARC aggregate reports for an app's domain: the mailbox they arrive in (its password encrypted
with the install's key, never returned or logged), each report read, and its rows. Rows keep only
the sending address, its confirmed host name and country, counts and the SPF, DKIM and DMARC
results: never an email address or any message text.
Uses: app.db. Used by: app.services.dmarc, app.routes.dmarc, worker.jobs.dmarc.
"""

from datetime import date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class DmarcMailbox(Base):
    __tablename__ = "dmarc_mailboxes"

    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), primary_key=True)
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=993)
    username: Mapped[str] = mapped_column(String(255))
    # Encrypted with the install's key (app.security.crypto). Never returned, never logged.
    password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    folder: Mapped[str] = mapped_column(String(200), default="INBOX")
    # How often the mailbox is read; 0 is off.
    every_hours: Mapped[int] = mapped_column(Integer, default=1)
    # Move read reports to <folder>/Done (only where the server can MOVE; never deletes).
    move_done: Mapped[bool] = mapped_column(Boolean, default=False)
    # Alert when an unknown server sends mail as the domain (the issue is kept either way).
    alert_unknown: Mapped[bool] = mapped_column(Boolean, default=True)
    # Where the last read stopped: mails up to this UID in this folder version were read. IMAP
    # numbers go up to 2^32 - 1, past a signed 32-bit column.
    uid_validity: Mapped[int] = mapped_column(BigInteger, default=0)
    last_uid: Mapped[int] = mapped_column(BigInteger, default=0)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # "ok" or "failed"; read_error in plain words for the dashboard (never a password).
    read_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    read_error: Mapped[str] = mapped_column(String(500), default="")
    read_new: Mapped[int] = mapped_column(Integer, default=0)  # reports the last read added
    # Test the connection: "queued", "ok" or "failed", when, and what it said.
    test_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    test_message: Mapped[str] = mapped_column(String(500), default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class DmarcReport(Base):
    __tablename__ = "dmarc_reports"
    __table_args__ = (
        UniqueConstraint("app_id", "org", "report_id", name="uq_dmarc_reports_app_report"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    org: Mapped[str] = mapped_column(String(255))  # the mail provider that sent it
    # A hash of the reporter's report id (ids often look like mail addresses).
    report_id: Mapped[str] = mapped_column(String(255))
    domain: Mapped[str] = mapped_column(String(255))
    policy: Mapped[str] = mapped_column(String(16), default="")
    day: Mapped[date] = mapped_column(Date)
    begin_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DmarcRecord(Base):
    __tablename__ = "dmarc_records"
    __table_args__ = (Index("ix_dmarc_records_app_day", "app_id", "day"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[int] = mapped_column(
        ForeignKey("dmarc_reports.id", ondelete="CASCADE"), index=True
    )
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"))
    day: Mapped[date] = mapped_column(Date)
    org: Mapped[str] = mapped_column(String(255))
    source_ip: Mapped[str] = mapped_column(String(45))
    # Only a reverse name that resolves back to the same address; "" when none.
    hostname: Mapped[str] = mapped_column(String(255), default="")
    service: Mapped[str] = mapped_column(String(64), default="")  # core.dmarc_senders
    country: Mapped[str] = mapped_column(String(2), default="")
    count: Mapped[int] = mapped_column(Integer)
    disposition: Mapped[str] = mapped_column(String(16), default="none")
    reason: Mapped[str] = mapped_column(String(32), default="")
    spf_aligned: Mapped[bool] = mapped_column(Boolean, default=False)
    dkim_aligned: Mapped[bool] = mapped_column(Boolean, default=False)
    spf_pass: Mapped[bool] = mapped_column(Boolean, default=False)
    dkim_pass: Mapped[bool] = mapped_column(Boolean, default=False)
    dkim_domain: Mapped[str] = mapped_column(String(255), default="")
