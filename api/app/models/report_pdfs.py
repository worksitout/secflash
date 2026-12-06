"""Table for a report's PDF files: one row per file asked for (full or for customers), its state
while the worker makes it, the one-time render token (stored hashed) and the finished file.

Uses: app.db. Used by: app.services.report_pdf, app.routes (report_pdfs, render),
worker.jobs.report_pdf, worker.maintenance.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, deferred, mapped_column

from app.db import Base, utcnow


class ReportPdf(Base):
    __tablename__ = "report_pdfs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    # "full" (the report's print view), "customer" (no paths, versions or evidence) or
    # "controls" (the evidence pack: the report by NIST SP 800-53 control).
    variant: Mapped[str] = mapped_column(String(16))
    # "a4" or "letter", as set in Settings when it was asked for.
    paper: Mapped[str] = mapped_column(String(8), default="a4")
    # queued, running, cancelling, done, failed or cancelled.
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # The queue job that makes it (no foreign key: the cleanup removes old jobs).
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # SHA-256 of the render token the worker's Chromium shows once. Cleared when the render ends.
    token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    token_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The file. Deferred, so listing rows never loads megabytes.
    data: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    size: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When the file stops being downloadable; the daily cleanup removes the row after it.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
