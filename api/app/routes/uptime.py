"""Uptime and SSL: the app's Gatus status (its availability endpoint, nothing else) over the last
7, 30 or 90 days, and the webhook Gatus calls when an app goes down or comes back (turned into an
uptime finding, which feeds alerts). A certificate or domain endpoint's alert only queues the
expiry look: it can't say the app is down, and it doesn't say what expired either (those endpoints
fail too when the site is down).
A repo-only app has no endpoint: its uptime is simply not known.

Uses: app.services.gatus, app.services.findings, worker.jobs.uptime (endpoint names, the look).
Used by: app.main.
"""

import hmac
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import App, Server, User
from app.routes.apps import get_app
from app.services.findings import record_results
from app.services.gatus import endpoint_uptime
from app.services.server_audits import uptime_alert
from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from worker.jobs.uptime import endpoint_key, expiry_app_id, firewall_answer, queue_expiry_check

router = APIRouter(tags=["uptime"])


UPTIME_DAYS = (7, 30, 90)


@router.get("/api/apps/{app_id}/uptime")
def app_uptime(
    app_id: int,
    days: Annotated[int, Query(description="7, 30 or 90; anything else is 30.")] = 30,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    if not app.url:
        return {"available": True, "known": False}  # a repo-only app: Gatus doesn't watch it
    return endpoint_uptime(endpoint_key(app.id), days=days if days in UPTIME_DAYS else 30)


class GatusAlert(BaseModel):
    endpoint: str
    group: str = ""
    state: str
    errors: str = ""
    conditions: str = ""


@router.post("/api/hooks/gatus", status_code=204, include_in_schema=False)
def gatus_hook(
    body: GatusAlert,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> None:
    token = get_settings().gatus_webhook_token
    if not token or not hmac.compare_digest(authorization, f"Bearer {token}"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad token")
    expiring = expiry_app_id(body.endpoint)
    if expiring is not None:
        if db.get(App, expiring) is not None:
            queue_expiry_check(db, expiring)
            db.commit()
        return
    if body.endpoint.startswith("server-"):
        suffix = body.endpoint.removeprefix("server-")
        server = db.get(Server, int(suffix)) if suffix.isdigit() else None
        if server is not None:
            uptime_alert(db, server, body.state)
            db.commit()
        return
    if not body.endpoint.startswith("app-"):
        return
    try:
        app = db.get(App, int(body.endpoint.removeprefix("app-")))
    except ValueError:
        return
    if app is None or not app.url:
        return  # a repo-only app has no endpoint; a stale alert for one is dropped
    findings: list[FindingIn] = []
    if body.state == "triggered" and firewall_answer(app) is not None:
        # Gatus counts any 4xx as down, but a firewall's challenge page means the site is there
        # and refused a robot: "couldn't check", not "down". Nothing opens, nothing closes.
        record_results(db, app, "uptime", [], keep_open=lambda f: True)
        db.commit()
        return
    if body.state == "triggered":
        findings.append(
            FindingIn(
                check_id="uptime.down",
                category=Category.uptime,
                severity=Severity.critical,
                title="App is down",
                location=app.url + "/",
                summary="Three checks in a row got no answer, or an error status.",
                evidence={"errors": body.errors[:2000], "conditions": body.conditions[:2000]},
                fix="Open the app, check the server and its logs; the evidence lists what failed.",
            )
        )
    record_results(db, app, "uptime", findings)
    db.commit()
