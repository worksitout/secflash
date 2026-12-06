"""GET /api/apps/:id/trends?days=30|90|365: score per report group, open issues by severity, daily
uptime and time to fix, for the Trends section on the app's Overview page.
GET /api/apps/:id/timeline?days=7|30|90: score, deploys and pushes, changes, issues and outages on
one time axis, for the timeline above it. Any logged-in user.

Uses: app.schemas.timeline, app.services (trends, timeline), app.routes.apps (get_app).
Used by: app.main.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.routes.apps import get_app
from app.schemas.timeline import Timeline
from app.services import timeline
from app.services.trends import app_trends

router = APIRouter(tags=["trends"])


@router.get("/api/apps/{app_id}/trends")
def trends(
    app_id: int,
    days: Annotated[int, Query(description="30, 90 or 365.")] = 30,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    return app_trends(db, app, days if days in (30, 90, 365) else 30)


@router.get("/api/apps/{app_id}/timeline", response_model=Timeline)
def app_timeline(
    app_id: int,
    days: Annotated[int, Query(description="7, 30 or 90.")] = 30,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    return timeline.app_timeline(db, app, days if days in timeline.PERIODS else 30)
