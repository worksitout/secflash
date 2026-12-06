"""Projects group apps, for example "Greenleaf" with its website, API and analytics.

Every app belongs to exactly one project. The dashboard's project switcher filters by it. A
project has a name, a description and a colour (one of app.schemas.projects.COLORS).
Uses: app.db. Used by: app.models.apps, app.routes.projects, app.services.projects.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    # Shown under the name on the Projects list and on Home with the project picked.
    description: Mapped[str] = mapped_column(String(300), default="", server_default="")
    color: Mapped[str] = mapped_column(String(16), default="blue", server_default="blue")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # In Trash since (app.services.trash) and who put it there.
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
