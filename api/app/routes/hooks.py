"""Calls from outside that start work: GitHub's signed webhook (a push starts the code scan, a
pull request starts its review for apps with reviews on) and per-app deploy hooks, plus making and
revoking a deploy hook (admins). These two POSTs carry no session and no CSRF header, so a
signature or a hashed secret is the only way in, and an unknown caller learns nothing. They never
start an attack check. A repo-only app gets no deploy hook (it has no website to check).

Uses: app.models.App, app.services (app_kind, change_reviews, deploy_hooks, scans, settings),
app.deps.
Used by: app.main.
"""

import hashlib
import hmac
import json
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import App, Scan, User
from app.services import app_gate, change_reviews, deploy_hooks
from app.services.app_kind import NO_ADDRESS
from app.services.scans import ScanRefused, create_scan
from app.services.settings import get_setting

router = APIRouter(include_in_schema=True)
NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "not found")


def _signed(body: bytes, secret: str, signature: str) -> bool:
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return signature.isascii() and hmac.compare_digest(f"sha256={digest}", signature)


def _start_code_scans(db: Session, payload: dict[str, Any]) -> int:
    repo = payload.get("repository") or {}
    name, default = str(repo.get("full_name") or ""), repo.get("default_branch")
    branch = str(payload.get("ref") or "").removeprefix("refs/heads/")
    apps = db.scalars(
        select(App).where(
            App.status == "active",
            App.parent_id.is_(None),  # a preview's code is its parent's
            App.repo_host == "github",  # this is GitHub's webhook
            func.lower(App.repo) == name.lower(),
            App.repo_last_sha.is_not(None),  # as the commit poll: scanned once by a person
        )
    )
    after = payload.get("after")
    started = 0
    for app in apps:
        if branch != (app.repo_branch or default) or after in (
            app.repo_last_sha,
            app.repo_tried_sha,
        ):
            continue
        live = select(Scan.id).where(Scan.app_id == app.id, Scan.status.in_(deploy_hooks.LIVE))
        if db.scalar(live.limit(1)) is not None:
            continue
        try:
            create_scan(db, app, trigger="commit", kinds=["code_scan"])
            app.repo_tried_sha = str(after)[:64] if after else None
            started += 1
        except ScanRefused:
            continue
    return started


@router.post("/api/hooks/github", include_in_schema=False)
async def github_webhook(
    request: Request,
    db: Session = Depends(get_db),
    event: str = Header(default="", alias="X-GitHub-Event"),
    signature: str = Header(default="", alias="X-Hub-Signature-256"),
) -> Response:
    secret = get_setting(db, "github_webhook_secret")
    if not secret:
        raise NOT_FOUND
    body = await request.body()
    if not _signed(body, secret, signature):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")
    if event not in ("push", "pull_request"):
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad body") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad body")
    if event == "push":
        _start_code_scans(db, payload)
    else:
        change_reviews.queue_for_pull_request(db, payload)
    db.commit()
    return Response(status_code=status.HTTP_202_ACCEPTED)


@router.post(
    "/api/hooks/deploy/{app_id}/{token}",
    status_code=status.HTTP_202_ACCEPTED,
    include_in_schema=False,
)
def deploy_hook(app_id: int, token: str, db: Session = Depends(get_db)) -> dict[str, bool]:
    if not deploy_hooks.matches(db, app_id, token):
        raise NOT_FOUND
    app = db.get(App, app_id)
    if app is None or not app_gate.is_open(db, app):
        raise NOT_FOUND
    try:
        started = deploy_hooks.run(db, app)
    except deploy_hooks.TooManyDeploys as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many deploys") from exc
    db.commit()
    return {"started": started}


def _app(db: Session, app_id: int) -> App:
    app = db.get(App, app_id)
    if app is None:
        raise NOT_FOUND
    return app


@router.get("/api/apps/{app_id}/deploy-hook")
def deploy_hook_state(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, bool]:
    return {"set": deploy_hooks.is_set(db, _app(db, app_id))}


@router.post("/api/apps/{app_id}/deploy-hook")
def make_deploy_hook(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, str]:
    """A new address, shown once. The old one stops working."""
    app = _app(db, app_id)
    if not app.url:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"{NO_ADDRESS} A deploy hook starts website checks; new commits start the code scan.",
        )
    token = deploy_hooks.create(db, app)
    db.commit()
    return {"url": deploy_hooks.url_for(app, token)}


@router.delete("/api/apps/{app_id}/deploy-hook", status_code=status.HTTP_204_NO_CONTENT)
def revoke_deploy_hook(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> Response:
    deploy_hooks.revoke(db, _app(db, app_id))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
