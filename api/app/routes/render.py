"""POST /api/render/report: the one call the report's print page makes while the worker's Chromium
turns it into a PDF. No session cookie: the X-Render-Token header carries the one-time token the
worker made for that PDF (app.services.report_pdf). It works once, for two minutes, only while
that PDF is being made, and answers with that one report's data and the branding; which report
is decided by the token's row, never by the caller. Anything else is a plain 404.

Uses: app.services.report_pdf. Used by: app.main, web/src/pages/render.
"""

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.services.report_pdf import redeem_token, render_bundle

router = APIRouter(prefix="/api/render", tags=["render"])

TOKEN_MAX = 128


@router.post("/report")
def render_report(
    token: str = Header(alias="X-Render-Token", default="", max_length=TOKEN_MAX),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pdf = redeem_token(db, token) if token else None
    bundle = render_bundle(db, pdf) if pdf is not None else None
    db.commit()  # the token is spent even when its report is gone
    if bundle is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    return bundle
