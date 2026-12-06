"""Monitoring's own answers: what changed in the last 30 days, the pull request reviews, each
app's code (last scan, open code issues, advisories), how the hourly drift checks are doing, and
its setup steps. The feed, the reviews and the code rows take `project_id` and `app_id`
(Monitoring's scope picker). Anyone logged in
may read them; only an admin marks the wizard finished. Nothing here starts work.

Uses: app.schemas.monitoring, app.services (change_reviews, drift, monitoring_code,
monitoring_feed, monitoring_setup).
Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.schemas.monitoring import (
    CodeWatch,
    DriftStatus,
    FeedRow,
    MonitoringSetup,
    ReviewRow,
    SetupFinished,
    SetupItem,
    SetupStep,
)
from app.services import (
    change_reviews,
    drift,
    monitoring_code,
    monitoring_feed,
    monitoring_setup,
)

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])


def _setup(db: Session) -> MonitoringSetup:
    return MonitoringSetup(
        steps=[
            SetupStep(
                id=s.id,
                title=s.title,
                text=s.text,
                done=s.done,
                items=[SetupItem.model_validate(i, from_attributes=True) for i in s.items],
            )
            for s in monitoring_setup.steps(db)
        ],
        finished=monitoring_setup.is_finished(db),
    )


@router.get("/feed", response_model=list[FeedRow])
def read_feed(
    project_id: int | None = None,
    app_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[dict[str, Any]]:
    return monitoring_feed.feed(db, project_id, app_id)


@router.get("/reviews", response_model=list[ReviewRow])
def read_reviews(
    project_id: int | None = None,
    app_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[dict[str, Any]]:
    """The newest review of each pull request: what the change added, or why it couldn't run."""
    return change_reviews.rows(db, project_id, app_id)


@router.get("/code", response_model=list[CodeWatch])
def read_code(
    project_id: int | None = None,
    app_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[dict[str, Any]]:
    """Each app with code: its last code scan, open code issues and open advisories."""
    return monitoring_code.code_watch(db, project_id, app_id)


@router.get("/drift", response_model=DriftStatus)
def read_drift(db: Session = Depends(get_db), _: User = Depends(current_user)) -> dict[str, Any]:
    return drift.status(db)


@router.get("/setup", response_model=MonitoringSetup)
def read_setup(db: Session = Depends(get_db), _: User = Depends(current_user)) -> MonitoringSetup:
    return _setup(db)


@router.put("/setup", response_model=MonitoringSetup)
def finish_setup(
    body: SetupFinished, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> MonitoringSetup:
    """Finished or skipped: the wizard stops opening by itself, for everyone."""
    monitoring_setup.set_finished(db, body.finished)
    db.commit()
    return _setup(db)
