"""GET /api/limits: the plan's limits and how much of each is used, read-only, for Settings →
General and for New report (whether attack-style checks are part of the plan). Limits are changed
only through the management API (app.routes.manage), never here and never over MCP.

Uses: app.services (limits, uploads), app.deps. Used by: app.main (web: api/hooks-limits).
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.services import limits, uploads
from core.uploads import MB

router = APIRouter(prefix="/api/limits", tags=["limits"])


class LimitsOut(BaseModel):
    # False on every install nothing holds back: the Settings block stays hidden.
    limited: bool
    # None: no limit.
    apps: int | None
    reports_per_day: int | None
    team_size: int | None
    retention_days: int | None
    # Whether attack-style checks may run at all.
    attack_checks: bool
    # The largest file one upload may be, in MB (the install's setting or the plan's lower one).
    upload_mb: int
    usage: limits.Usage


def limits_out(db: Session) -> LimitsOut:
    saved = limits.get(db)
    return LimitsOut(
        limited=limits.is_limited(db),
        apps=saved.apps,
        reports_per_day=saved.reports_per_day,
        team_size=saved.team_size,
        retention_days=saved.retention_days,
        attack_checks=limits.attack_checks_allowed(db),
        upload_mb=uploads.max_bytes(db) // MB,
        usage=limits.usage(db),
    )


@router.get("", response_model=LimitsOut)
def read_limits(db: Session = Depends(get_db), _: User = Depends(current_user)) -> LimitsOut:
    return limits_out(db)
