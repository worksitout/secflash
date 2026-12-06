"""RE exposure of one app: the score, what an attacker gets today and the fix plan ordered by
impact (core.scoring weighs each kind of giveaway).

Uses: app.services.re_exposure, app.routes.apps. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.routes.apps import get_app
from app.schemas.re_exposure import ReExposureOut
from app.services import re_exposure

router = APIRouter(prefix="/api/apps", tags=["re_exposure"])


@router.get("/{app_id}/re", response_model=ReExposureOut)
def app_re_exposure(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return re_exposure.build(db, get_app(db, app_id))
