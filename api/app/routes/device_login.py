"""Sign in with the browser for the secflash command and the VS Code add-on. The tool calls start
and poll with no login (it has no token yet; start is limited per address). The /device page
calls the other three with the session cookie, two-factor done and the CSRF header, like every
dashboard change: whoever may make a token on the MCP page may allow a sign-in, and the token is
theirs. Poll answers like RFC 8628: 400 with error authorization_pending, slow_down,
access_denied or expired_token, or 200 with the token, once. Not reachable over MCP.

Uses: app.services.device_login, app.services.mcp_permissions, app.deps.
Used by: app.main (web: DevicePage, cli/secflash_cli/device.py, editor/vscode/src/core/device.ts).
"""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import client_ip, current_user
from app.models import DeviceLogin, User
from app.services import device_login
from app.services.mcp_permissions import PRESET_INFO

router = APIRouter(prefix="/api/device", tags=["device"])

ERROR_TEXT = {
    "authorization_pending": "Waiting for you to allow it in the browser.",
    "slow_down": "Polled too fast; wait the interval.",
    "access_denied": "The sign-in was denied.",
    "expired_token": "The sign-in has expired or was already used.",
}


class DeviceStartIn(BaseModel):
    client: Literal["cli", "vscode"]
    # The computer's name, shown on the page and in the token's name.
    name: str | None = Field(default=None, max_length=200)


class DeviceStartOut(BaseModel):
    device_code: str
    user_code: str
    verify_url: str
    expires_in: int
    interval: int


class DevicePollIn(BaseModel):
    device_code: str = Field(min_length=1, max_length=200)


class DevicePollOut(BaseModel):
    token: str
    server_url: str


class DeviceRequestOut(BaseModel):
    client: Literal["cli", "vscode"]
    # "VS Code" or "secflash CLI".
    client_label: str
    name: str
    created_at: datetime
    expires_at: datetime
    ip: str
    # The token it gets: the "Editor and installs" preset, its label and one line.
    access: str
    access_text: str


class DeviceAnswer(BaseModel):
    status: Literal["approved", "denied"]


@router.post("/start", response_model=DeviceStartOut)
def start(body: DeviceStartIn, request: Request, db: Session = Depends(get_db)) -> DeviceStartOut:
    try:
        out = device_login.start(db, body.client, body.name, client_ip(request))
    except device_login.Refused as exc:
        db.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(exc)) from exc
    db.commit()
    return DeviceStartOut(**out.__dict__)


@router.post(
    "/poll",
    response_model=DevicePollOut,
    responses={400: {"description": "error: authorization_pending, slow_down, ..."}},
)
def poll(body: DevicePollIn, db: Session = Depends(get_db)) -> DevicePollOut | JSONResponse:
    out = device_login.poll(db, body.device_code)
    db.commit()
    if isinstance(out, device_login.Granted):
        return DevicePollOut(token=out.token, server_url=out.server_url)
    answer = {
        "error": out.error,
        "error_description": ERROR_TEXT[out.error],
        "interval": out.interval,
    }
    return JSONResponse(answer, status_code=400)


def _pending(db: Session, user_code: str, *, lock: bool = False) -> DeviceLogin:
    try:
        return device_login.pending(db, user_code, lock=lock)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


@router.get("/{user_code}", response_model=DeviceRequestOut)
def read_request(
    user_code: str, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> DeviceRequestOut:
    row = _pending(db, user_code)
    preset = next(p for p in PRESET_INFO if p.id == device_login.SCOPE)
    return DeviceRequestOut(
        client="vscode" if row.client == "vscode" else "cli",
        client_label=device_login.CLIENTS.get(row.client, row.client),
        name=row.name,
        created_at=row.created_at,
        expires_at=row.expires_at,
        ip=row.ip,
        access=preset.label,
        access_text=preset.text,
    )


@router.post("/{user_code}/approve", response_model=DeviceAnswer)
def approve(
    user_code: str, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> DeviceAnswer:
    device_login.approve(db, _pending(db, user_code, lock=True), user)
    db.commit()
    return DeviceAnswer(status="approved")


@router.post("/{user_code}/deny", response_model=DeviceAnswer)
def deny(
    user_code: str, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> DeviceAnswer:
    device_login.deny(db, _pending(db, user_code, lock=True), user)
    db.commit()
    return DeviceAnswer(status="denied")
