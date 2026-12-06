"""The Protections page: the list of outside tools and services with each one's state (anyone
logged in may read), and Check now (admins only), which queues the read-only job that refreshes a
state: the Server page's Verify for a server tool, the Cloud check for a GitHub setting. Nothing
runs inside the request.

Uses: app.services (protection_page, protections), app.routes.servers (ensure_local),
app.schemas.protections. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.routes.servers import ensure_local
from app.schemas.protections import ProtectionsPage
from app.services import protection_page, protections

router = APIRouter(prefix="/api/protections", tags=["protections"])


@router.get("", response_model=ProtectionsPage)
def read_protections(
    db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return protection_page.page(db, ensure_local(db))


@router.post("/{tool_id}/check", response_model=ProtectionsPage, status_code=202)
def check_protection(
    tool_id: str, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any]:
    local = ensure_local(db)
    try:
        protection_page.check(db, local, tool_id)
    except KeyError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such protection") from exc
    except protections.VerifyBusy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except (protection_page.NothingToCheck, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return protection_page.page(db, local)
