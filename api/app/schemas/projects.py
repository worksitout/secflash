"""Shapes for projects: what a project is made with and changed to, a project as listed (with
how many apps it has and whether the caller pinned it), and the numbers the Projects list shows
per project.

Uses: pydantic, app.schemas.apps (SeverityCounts). Used by: app.routes.projects,
app.services.project_stats.
"""

from datetime import datetime
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.apps import SeverityCounts

# The six colours a project can have. The dashboard has one design token per name.
ProjectColor = Literal["blue", "orange", "green", "amber", "pink", "violet"]
COLORS: tuple[str, ...] = get_args(ProjectColor)


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)
    # Left out: one of COLORS by the new project's id, so projects in a row differ.
    color: ProjectColor | None = None


class ProjectUpdate(BaseModel):
    """Only the fields sent are changed."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=300)
    color: ProjectColor | None = None


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    description: str = ""
    color: ProjectColor = "blue"
    created_at: datetime
    app_count: int = 0
    # The caller pinned it: their dashboard opens on this project.
    pinned: bool = False


class ProjectStats(BaseModel):
    project_id: int
    open_issues: SeverityCounts
    # How many of its apps have an address (a repo on its own has none).
    websites: int
    # The mean 30-day uptime (0 to 1) of the project's websites; None when it has none that are
    # watched, or uptime can't be read right now.
    uptime_30d: float | None
    # When the newest report of any of its apps finished.
    last_report_at: datetime | None
