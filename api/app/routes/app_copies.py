"""Copies of an app: POST /api/apps/:id/duplicate makes a new app at another address with the same
settings (app.services.app_copy), none of the data. Members may duplicate (they can add apps), but
a member's copy takes only the settings a member may change, and the answer names the rest. The
new address goes through the SSRF guard's name and port checks like any new app, and Gatus picks
the new app up on its next config sync. Previews (app.services.previews): POST
/api/apps/:id/previews makes a short-lived child at a preview address (members only at an address
matching the app's preview patterns), POST /api/apps/:id/keep keeps one 7 more days (admins or
its maker).

Uses: app.services (app_copy, previews, events, roles), app.routes.apps (helpers), core.targets.
Used by: app.main.
"""

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import App, User
from app.routes.apps import app_out, get_app, get_project
from app.schemas.apps import AppDuplicate, AppOut, DuplicateOut, PreviewCreate
from app.services import limits
from app.services.app_copy import copy_settings
from app.services.app_lookup import find_app, taken
from app.services.events import log_event
from app.services.previews import PreviewRefused, keep, make_preview, may_keep
from app.services.roles import refuse_member
from core.targets import TargetBlocked, check_url, normalize_app_url

router = APIRouter(prefix="/api/apps", tags=["apps"])


def checked_origin(db: Session, url: str, what: str = "app") -> tuple[str, str, int | None]:
    """The new app's origin, host and explicit port, after the SSRF guard's name and port
    checks; 422 when the guard refuses it, 409 when an app already has that address."""
    try:
        origin, host, port = normalize_app_url(url)
        check_url(origin, [port] if port else [])
    except TargetBlocked as exc:
        raise HTTPException(422, f"can't add this {what}: {exc}") from exc
    if (found := find_app(db, url=origin)) is not None:
        raise taken(found, "an app with this address is already added")
    return origin, host, port


@router.post("/{app_id}/duplicate", response_model=DuplicateOut, status_code=201)
def duplicate_app(
    app_id: int,
    body: AppDuplicate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> DuplicateOut:
    src = get_app(db, app_id)
    limits.check_app(db)
    origin, host, port = checked_origin(db, body.url)
    project_id = (
        get_project(db, body.project_id).id if body.project_id is not None else src.project_id
    )
    dst = App(
        project_id=project_id,
        name=(body.name.strip() or f"{src.name} (copy)")[:255],
        url=origin,
        host=host,
        status="active",
        added_via="dashboard",
        allowed_ports=[port] if port else [],
    )
    db.add(dst)
    db.flush()
    not_copied = copy_settings(db, src, dst, full=user.is_admin)
    log_event(
        db,
        "app_added",
        f"{dst.name} added as a copy of {src.name}",
        app_id=dst.id,
        actor="user",
        data={"copied_from": src.id, "not_copied": not_copied},
    )
    db.commit()
    return DuplicateOut(**app_out(db, dst).model_dump(), not_copied=not_copied)


@router.post("/{app_id}/previews", response_model=AppOut, status_code=201)
def create_preview(
    app_id: int,
    body: PreviewCreate,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AppOut:
    """A preview of this app (app.services.previews). A member only at an address matching one of
    the app's preview patterns; an admin at any address. An existing preview with the same address
    is reused and kept for the full time again (200 instead of 201)."""
    parent = get_app(db, app_id)
    try:
        made = make_preview(db, parent, body.url, days=body.days, admin=user.is_admin)
    except PreviewRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    db.commit()
    if not made.created:
        response.status_code = status.HTTP_200_OK
    return app_out(db, made.app)


@router.post("/{app_id}/keep", response_model=AppOut)
def keep_preview(
    app_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> AppOut:
    """Keep a preview 7 more days (admins, or the person who made it)."""
    app = get_app(db, app_id)
    if app.parent_id is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "only a preview expires")
    if not may_keep(app, user.id, user.is_admin):
        raise refuse_member("keeping someone else's preview longer")
    until = keep(app)
    log_event(
        db,
        "settings_changed",
        f"Preview {app.name} kept until {until.date().isoformat()}",
        app_id=app.id,
        actor="user",
    )
    db.commit()
    return app_out(db, app)
