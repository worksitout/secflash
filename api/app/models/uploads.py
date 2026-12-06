"""The uploads table: one row per file a person uploaded to be scanned (a repo zip or a mobile
build file). It says who sent it, when, how large it was, its kind and sha256, which scan read
it and when the file was deleted. The row stays after the file is gone, so the Logs and the
sweep can account for every upload; nothing from inside the file is ever written here.

state: "stored" (waiting for its scan), "scanned" (read, file deleted), "failed" (its scan
failed or was cancelled, file deleted), "expired" (never read within 24 hours, file deleted).

The upload_sessions table: one row per file that is arriving in parts (app.services.upload_parts).
It ties the parts to the person who started it, says how many bytes were promised and how many
have arrived, and when it lapses. The row goes when the last part is in, or with its file.
Uses: app.db. Used by: app.services (uploads, upload_parts), app.routes (uploads, upload_parts),
worker.jobs.uploads.
"""

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Upload(Base):
    __tablename__ = "uploads"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    kind: Mapped[str] = mapped_column(String(16))  # core.uploads.KINDS
    # The name the person's file had, cut to safe characters: shown back to them, never a path.
    filename: Mapped[str] = mapped_column(String(255), default="")
    # The random name the file has in the upload folder; nothing else leads to it.
    stored_name: Mapped[str] = mapped_column(String(64), unique=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(16), default="stored", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UploadSession(Base):
    __tablename__ = "upload_sessions"

    # The upload id: 32 random hex characters made here, also the temporary file's name.
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # What the single-request upload takes as its query, kept until the last part. The app and
    # project are plain numbers: they are checked again when the file is accepted.
    wanted: Mapped[str] = mapped_column(String(16))
    filename: Mapped[str] = mapped_column(String(300), default="")
    target_app_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    project_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_bytes: Mapped[int] = mapped_column(BigInteger)
    received_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Moved on with every part; past it the file is deleted.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
