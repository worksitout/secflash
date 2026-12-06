"""Settings → Advanced → Report PDFs: the name and logo shown in a report PDF's header and the
paper size. GET and PUT /api/settings/pdf-branding (name, paper), PUT and DELETE
/api/settings/pdf-branding/logo (a PNG, sent as base64). Admins only.

Uses: app.services.pdf_branding, app.services.events. Used by: app.main.
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.services import pdf_branding
from app.services.events import log_event

router = APIRouter(prefix="/api/settings/pdf-branding", tags=["settings"])


class BrandingOut(BaseModel):
    # Empty: SecFlash's own wordmark.
    name: str
    # The logo as a PNG data URI, or None.
    logo: str | None
    paper: Literal["a4", "letter"]


class BrandingIn(BaseModel):
    name: str = Field(max_length=200)
    paper: Literal["a4", "letter"]


class LogoIn(BaseModel):
    # The PNG file, base64. A 200 KB file is about 270,000 characters.
    png_base64: str = Field(min_length=1, max_length=300_000)


def _saved(db: Session, what: str) -> BrandingOut:
    log_event(db, "settings_changed", f"Report PDFs: {what}", actor="user")
    db.commit()
    return BrandingOut(**pdf_branding.branding(db))


@router.get("", response_model=BrandingOut)
def read_branding(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> BrandingOut:
    return BrandingOut(**pdf_branding.branding(db))


@router.put("", response_model=BrandingOut)
def update_branding(
    body: BrandingIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> BrandingOut:
    try:
        pdf_branding.set_details(db, body.name, body.paper)
    except pdf_branding.BrandingInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return _saved(db, "name and paper size changed")


@router.put("/logo", response_model=BrandingOut)
def update_logo(
    body: LogoIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> BrandingOut:
    try:
        pdf_branding.set_logo(db, body.png_base64)
    except pdf_branding.BrandingInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return _saved(db, "logo changed")


@router.delete("/logo", response_model=BrandingOut)
def remove_logo(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> BrandingOut:
    pdf_branding.clear_logo(db)
    return _saved(db, "logo removed")
