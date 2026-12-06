"""Table for pull request reviews: one row per pull request and head commit, with what the change
added (result), whether it passed the app's floor (verdict), why it couldn't run (error) and what
reached GitHub (posted, comment_id). Rows go with their app.

Uses: app.db. Used by: app.services.change_reviews, worker.jobs.change_review, worker.maintenance.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class ChangeReview(Base):
    __tablename__ = "change_reviews"
    __table_args__ = (
        UniqueConstraint("app_id", "repo", "number", "head_sha", name="uq_change_reviews_head"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    repo: Mapped[str] = mapped_column(String(201))
    number: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(255), default="")
    head_sha: Mapped[str] = mapped_column(String(64))
    # The branch the pull request goes into.
    base_ref: Mapped[str] = mapped_column(String(255))
    # queued, running, done, failed (couldn't run: error says why) or superseded (the pull
    # request moved on before this commit was read).
    status: Mapped[str] = mapped_column(String(16), default="queued")
    # pass or fail against the app's floor, once done.
    verdict: Mapped[str] = mapped_column(String(8), default="", server_default="")
    error: Mapped[str] = mapped_column(Text, default="", server_default="")
    # What the change added: items, packages, scanners, unchecked (worker.jobs.change_review).
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # What reached GitHub: status, comment, inline (the places commented on), error.
    posted: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # The summary comment on the pull request, updated in place by later reviews.
    comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
