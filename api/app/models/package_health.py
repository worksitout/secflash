"""package_health: OpenSSF Scorecard's answer for the repo behind each app package, kept so the
Dependencies list shows a health score without asking again. Filled only while an admin has the
package health lookup on (worker.jobs.threats.health); read by app.services.package_health.
Uses: app.db. Used by: app.models, app.services.package_health, worker.jobs.threats.health.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class PackageHealth(Base):
    """One package name: its repo (github.com/owner/name, "" when the registry names none) and,
    for a repo Scorecard has scored, the score and each check's score (-1: it couldn't tell)."""

    __tablename__ = "package_health"

    ecosystem: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    repo: Mapped[str] = mapped_column(String(255), default="")
    repo_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # scored, not_scored (Scorecard has no score for the repo), no_repo, or "" before the lookup.
    state: Mapped[str] = mapped_column(String(16), default="")
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    checks: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    scored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
