"""The updates and backup watch of a server: what the Server page shows from it, the hours after
which an old backup alerts (admins), the "I ran a restore test" record, and the door Diun's
newer-image notices come in by.

That door, POST /internal/hooks/diun, sits outside /api on purpose: Caddy only passes /api on, so
it answers inside the compose network alone, and it wants DIUN_WEBHOOK_TOKEN as a bearer token
(never logged; empty means every call is refused). It reads a notice and never changes a host.
Uses: app.services (events, newer_images, server_watch), app.routes.servers (get_server_or_404),
core.config, core.cloud_mode. Used by: app.main.
"""

import hmac
import json
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import User
from app.routes.servers import get_server_or_404
from app.schemas.servers import BackupAlertIn, ServerWatchOut
from app.services import newer_images, server_watch
from app.services.events import log_event
from core import cloud_mode
from core.config import get_settings

router = APIRouter(prefix="/api/servers", tags=["servers"])
internal = APIRouter(include_in_schema=False)
MAX_NOTICE = 20_000


@router.get("/{server_id}/watch", response_model=ServerWatchOut | None)
def get_watch(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any] | None:
    """None for a server that isn't the box SecFlash runs on: nothing of this shows from outside."""
    return server_watch.overview(db, get_server_or_404(db, server_id))


@router.put("/{server_id}/watch/backup-alert", response_model=ServerWatchOut | None)
def set_backup_alert(
    server_id: int,
    body: BackupAlertIn,
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
) -> dict[str, Any] | None:
    server = get_server_or_404(db, server_id)
    try:
        server_watch.save_backup_hours(db, body.hours)
    except server_watch.WatchInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    words = server_watch.HOURS_LABEL[body.hours].lower()
    log_event(db, "backup_alert_changed", f"Backup alert set to {words}", user=user)
    db.commit()
    return server_watch.overview(db, server)


@router.post("/{server_id}/watch/restore-test", response_model=ServerWatchOut | None)
def record_restore_test(
    server_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> dict[str, Any] | None:
    """Keep the date and the user's ID. SecFlash never restores anything itself."""
    server = get_server_or_404(db, server_id)
    try:
        server_watch.record_restore_test(db, server, user)
    except server_watch.WatchInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return server_watch.overview(db, server)


async def _notice(request: Request, authorization: str = Header(default="")) -> bytes:
    """The body of a call that carries the token. The token is checked before a byte is read."""
    token = get_settings().diun_webhook_token
    if not token or not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad token")
    if not cloud_mode.host_checks_allowed():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_NOTICE:
            raise HTTPException(413, "notice too large")
    return raw


@internal.post("/internal/hooks/diun", status_code=204)
def diun_hook(raw: bytes = Depends(_notice), db: Session = Depends(get_db)) -> None:
    """Any content type: Diun sends JSON whatever header it was given."""
    try:
        notice = json.loads(raw)
    except ValueError as exc:
        raise HTTPException(422, "not JSON") from exc
    if not isinstance(notice, dict):
        raise HTTPException(422, "not a notice")
    newer_images.record(db, notice)
    db.commit()
