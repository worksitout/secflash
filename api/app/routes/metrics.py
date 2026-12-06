"""The metrics endpoint for Prometheus and its token. GET /api/metrics answers only to the token in
an Authorization: Bearer header (never in the address) and doesn't exist while no token is saved.
An admin makes the token (shown once, stored hashed), replaces it or revokes it under
/api/settings/metrics. Stays on in the hosted version: it says nothing about the box.

Uses: app.services (metrics, metrics_token, events), prometheus_client. Used by: app.main.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.services import metrics, metrics_token
from app.services.events import log_event
from core.config import get_settings

PATH = "/api/metrics"
router = APIRouter(tags=["metrics"])


class MetricsOut(BaseModel):
    # False: no token, so the endpoint answers 404.
    enabled: bool
    # How the token starts, to tell it from another one. Never the token.
    prefix: str | None
    created_at: datetime | None
    # The address to give Prometheus.
    url: str


class MetricsTokenOut(MetricsOut):
    # Shown this once.
    token: str


def _out(db: Session) -> MetricsOut:
    url = get_settings().secflash_base_url.rstrip("/") + PATH
    return MetricsOut.model_validate({**metrics_token.info(db), "url": url})


@router.get(PATH, response_class=Response, responses={200: {"content": {"text/plain": {}}}})
def read_metrics(
    authorization: str = Header(default=""), db: Session = Depends(get_db)
) -> Response:
    if not metrics_token.enabled(db):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    scheme, _, given = authorization.partition(" ")
    if scheme.lower() != "bearer" or not metrics_token.matches(db, given.strip()):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Send the metrics token as a Bearer header.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return Response(metrics.render(db), media_type=CONTENT_TYPE_LATEST)


@router.get("/api/settings/metrics", response_model=MetricsOut)
def read_metrics_settings(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> MetricsOut:
    return _out(db)


@router.post("/api/settings/metrics/token", response_model=MetricsTokenOut)
def create_metrics_token(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> MetricsTokenOut:
    """Make the token. One made earlier stops working."""
    replaced = metrics_token.enabled(db)
    plain = metrics_token.create(db)
    what = "replaced" if replaced else "created"
    log_event(db, "settings_changed", f"Metrics token {what}", actor="user")
    db.commit()
    return MetricsTokenOut(**_out(db).model_dump(), token=plain)


@router.delete("/api/settings/metrics/token", response_model=MetricsOut)
def revoke_metrics_token(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> MetricsOut:
    """Revoke the token: the endpoint is off again."""
    if metrics_token.enabled(db):
        metrics_token.revoke(db)
        log_event(db, "settings_changed", "Metrics token revoked", actor="user")
        db.commit()
    return _out(db)
