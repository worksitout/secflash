"""The newest SBOM (CycloneDX, gzipped) of each app's repo, written by the code scan. One row per
app, replaced by every scan that made one; it goes with the app (ON DELETE CASCADE).
Uses: app.db. Used by: app.services.sbom.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class AppSbom(Base):
    __tablename__ = "app_sboms"

    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    repo: Mapped[str] = mapped_column(String(255), default="")
    commit: Mapped[str] = mapped_column(String(64), default="")
    packages: Mapped[int] = mapped_column(Integer, default=0)
    licenses: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[bytes] = mapped_column(LargeBinary)  # gzipped CycloneDX JSON
