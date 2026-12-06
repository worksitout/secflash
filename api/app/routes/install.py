"""The install itself: whether it is the hosted version, so the dashboard leaves out what a
hosted box doesn't have (the local server, your own model server).

Uses: core.cloud_mode, app.deps. Used by: app.main.
"""

from fastapi import APIRouter, Depends

from app.deps import current_user
from app.models import User
from app.schemas.install import InstallOut
from core import cloud_mode

router = APIRouter(prefix="/api", tags=["install"])


@router.get("/install", response_model=InstallOut)
def read_install(_: User = Depends(current_user)) -> InstallOut:
    return InstallOut(hosted=cloud_mode.enabled())
