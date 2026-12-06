"""The OAuth consent page's API: show who asks to connect, then approve (a preset, or each tool
set to Allow, Ask first or Block) or deny.
Any logged-in person, with the session cookie and CSRF header like every dashboard change; the
token it makes is theirs and can never do more than they may. The answer is a redirect address
the page sends the browser to (the client's callback with the code).

Uses: app.services.mcp_oauth. Used by: app.main (web: McpAuthorizePage).
"""

from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import McpOAuthRequest, User
from app.services import mcp_oauth

router = APIRouter(prefix="/api/mcp-oauth", tags=["mcp"])


class SignInRequest(BaseModel):
    client_name: str
    client_uri: str | None
    redirect_uri: str
    redirect_host: str
    wants_full: bool
    expires_at: datetime


class Approve(BaseModel):
    scope: Literal["read", "careful", "full", "checks", "custom"] = "read"
    # Only for scope "custom": each tool's mode (left out: Block); `tools` is the short form
    # (those Allow, the rest Block).
    modes: dict[str, Literal["allow", "ask", "block"]] | None = Field(default=None, max_length=200)
    tools: list[str] | None = Field(default=None, max_length=200)


class Redirect(BaseModel):
    redirect: str


def _pending(db: Session, request_id: str) -> tuple[McpOAuthRequest, dict[str, Any]]:
    try:
        return mcp_oauth.pending_request(db, request_id)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


@router.get("/requests/{request_id}", response_model=SignInRequest)
def read_request(
    request_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> SignInRequest:
    req, info = _pending(db, request_id)
    redirect = str(req.params["redirect_uri"])
    return SignInRequest(
        client_name=mcp_oauth.client_name(info),
        client_uri=str(info["client_uri"]) if info.get("client_uri") else None,
        redirect_uri=redirect,
        redirect_host=urlsplit(redirect).netloc,
        wants_full="full" in (req.params.get("scopes") or []),
        expires_at=req.expires_at,
    )


@router.post("/requests/{request_id}/approve", response_model=Redirect)
def approve(
    request_id: str,
    body: Approve,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Redirect:
    req, info = _pending(db, request_id)
    try:
        to = mcp_oauth.approve(db, req, info, body.scope, body.modes, body.tools, user_id=user.id)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return Redirect(redirect=to)


@router.post("/requests/{request_id}/deny", response_model=Redirect)
def deny(
    request_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> Redirect:
    req, _info = _pending(db, request_id)
    to = mcp_oauth.deny(req)
    db.commit()
    return Redirect(redirect=to)
