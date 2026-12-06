"""Table for the issues SecFlash opened for findings (App settings): which finding, in which
tracker and where in it, the issue's number and address, its state as SecFlash last left it and
when it was last synced. Named for GitHub, the first tracker; Linear and Jira rows live here too.
Rows go with their app and finding.

Uses: app.db. Used by: app.services.github_issues, worker.jobs.github_issues.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class GithubIssue(Base):
    __tablename__ = "github_issues"
    __table_args__ = (UniqueConstraint("finding_id", "repo", name="uq_github_issues_finding_repo"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    # github, linear or jira.
    tracker: Mapped[str] = mapped_column(String(16), default="github", server_default="github")
    # Where the issue lives: GitHub's "owner/name", Linear's team ID, Jira's "site host/PROJECT". A
    # place linked later starts its own issues.
    repo: Mapped[str] = mapped_column(String(201))
    number: Mapped[int] = mapped_column(Integer)
    url: Mapped[str] = mapped_column(String(512))
    # Linear and Jira: the tracker's own id for later calls, and what a person reads (ENG-12).
    ref: Mapped[str] = mapped_column(String(64), default="", server_default="")
    key: Mapped[str] = mapped_column(String(64), default="", server_default="")
    # open; closed (by SecFlash, or found closed when the finding was fixed or ignored); gone
    # (deleted or moved in the tracker: never recreated).
    state: Mapped[str] = mapped_column(String(16), default="open")
    # Why it is closed: fixed, ignored, or person (someone closed it in the tracker first).
    closed_reason: Mapped[str] = mapped_column(String(16), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
