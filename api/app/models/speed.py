"""Table for speed lab results: one row per key page per scan (the median of 3 runs).

Uses: app.db. Used by: worker.jobs.speed, app.routes.speed.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class SpeedRun(Base):
    __tablename__ = "speed_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    page_url: Mapped[str] = mapped_column(String(2048), index=True)
    strategy: Mapped[str] = mapped_column(String(16), default="mobile")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    lcp_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    fcp_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    tbt_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    cls: Mapped[float | None] = mapped_column(Float, nullable=True)
    si_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Scores of all 3 runs, top opportunities, third-party summary. Not the raw report.
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
