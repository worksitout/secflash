"""The Threats answers for the Monitoring area and Home: the packages to act on (one row per
package, paged), one package's advisories (paged, worst first), the ranked list of threats by
state (paged), and the summary counts with each feed's health. Any logged-in user may read
them. Nothing here starts work:
the hourly sync (worker.jobs.threats) fills these tables. `project_id` keeps a list to one
project's apps and every server; `app_id` to one app alone (Monitoring's scope picker).

Uses: app.schemas.threats, app.services (threats, threat_packages). Used by: app.main.
"""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.schemas.threats import (
    ThreatAdvisoryPage,
    ThreatList,
    ThreatPackagePage,
    ThreatSummary,
)
from app.services import threat_packages, threats

router = APIRouter(prefix="/api/threats", tags=["threats"])
State = Literal["affects", "may_affect", "watching", "fixed"]
View = Literal["update", "no_fix", "fixed"]


@router.get("", response_model=ThreatList)
def list_threats(
    state: Annotated[list[State] | None, Query()] = None,
    project_id: int | None = None,
    app_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return threats.list_threats(
        db,
        states=state or (),
        project_id=project_id,
        app_id=app_id,
        limit=limit,
        offset=offset,
    )


@router.get("/packages", response_model=ThreatPackagePage)
def list_packages(
    view: View = "update",
    project_id: int | None = None,
    app_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    """One row per package: to update (default), with no fix yet, or fixed."""
    return threat_packages.packages(
        db, view=view, project_id=project_id, app_id=app_id, limit=limit, offset=offset
    )


@router.get("/packages/advisories", response_model=ThreatAdvisoryPage)
def package_advisories(
    ecosystem: str,
    name: str,
    project_id: int | None = None,
    app_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    """The advisories about one package, worst first."""
    return threat_packages.advisories(
        db,
        ecosystem=ecosystem,
        name=name,
        project_id=project_id,
        app_id=app_id,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=ThreatSummary)
def threat_summary(
    project_id: int | None = None,
    app_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return threats.summary(db, project_id, app_id)
