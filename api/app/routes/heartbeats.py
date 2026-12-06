"""Heartbeats: the open ping address and the signed-in routes behind the Monitoring page.
The ping (GET or POST /api/hb/<token>, plus /start and /fail) carries no session and no CSRF
header: the long random token is the only way in, the body is never read, every caller is limited
per address, and a known and an unknown token get the same answer. The token stays out of the
logs (core.logs hides it in uvicorn's access log, the Caddyfile in Caddy's). Reading needs a
sign-in; making, changing, renewing and removing a heartbeat are for admins. Not on MCP.

Uses: app.services.heartbeats, app.schemas.heartbeats, app.deps. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, client_ip, current_user
from app.models import Heartbeat, Project, User
from app.schemas.heartbeats import HeartbeatCreated, HeartbeatIn, HeartbeatList, HeartbeatOut
from app.services import heartbeats as hb

router = APIRouter(prefix="/api/heartbeats", tags=["heartbeats"])
pings = APIRouter(prefix=hb.PATH, include_in_schema=False)

OK = "OK\n"


def _ping(request: Request, db: Session, token: str, kind: str) -> Response:
    if not hb.LIMIT.allow(client_ip(request)):
        return PlainTextResponse("Too many pings from this address.\n", status_code=429)
    hb.record_ping(db, token, kind)
    return PlainTextResponse(OK)


@pings.api_route("/{token}", methods=["GET", "POST"])
def ping(token: str, request: Request, db: Session = Depends(get_db)) -> Response:
    return _ping(request, db, token, "")


@pings.api_route("/{token}/start", methods=["GET", "POST"])
def ping_start(token: str, request: Request, db: Session = Depends(get_db)) -> Response:
    return _ping(request, db, token, "start")


@pings.api_route("/{token}/fail", methods=["GET", "POST"])
def ping_fail(token: str, request: Request, db: Session = Depends(get_db)) -> Response:
    return _ping(request, db, token, "fail")


def _get(db: Session, heartbeat_id: int) -> Heartbeat:
    h = db.get(Heartbeat, heartbeat_id)
    project = db.get(Project, h.project_id) if h is not None else None
    if h is None or project is None or project.deleted_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such heartbeat")
    return h


@router.get("", response_model=HeartbeatList)
def list_heartbeats(
    project_id: int | None = None,
    app_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return hb.overview(db, project_id, app_id)


@router.post("", response_model=HeartbeatCreated, status_code=status.HTTP_201_CREATED)
def create_heartbeat(
    body: HeartbeatIn, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> dict[str, Any]:
    try:
        h, token = hb.create(db, user, **body.model_dump())
    except hb.HeartbeatInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return {
        "heartbeat": hb.one_out(db, h),
        "ping_url": hb.ping_url(token),
        "reachable": hb.reachable(hb.base_url()),
    }


@router.put("/{heartbeat_id}", response_model=HeartbeatOut)
def update_heartbeat(
    heartbeat_id: int,
    body: HeartbeatIn,
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
) -> dict[str, Any]:
    h = _get(db, heartbeat_id)
    try:
        hb.update(db, h, user, **body.model_dump())
    except hb.HeartbeatInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return hb.one_out(db, h)


@router.post("/{heartbeat_id}/address", response_model=HeartbeatCreated)
def new_address(
    heartbeat_id: int, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> dict[str, Any]:
    """A new ping address, shown once; the old one stops working."""
    h = _get(db, heartbeat_id)
    token = hb.renew_token(db, h, user)
    db.commit()
    return {
        "heartbeat": hb.one_out(db, h),
        "ping_url": hb.ping_url(token),
        "reachable": hb.reachable(hb.base_url()),
    }


@router.delete("/{heartbeat_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_heartbeat(
    heartbeat_id: int, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> Response:
    hb.delete(db, _get(db, heartbeat_id), user)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
