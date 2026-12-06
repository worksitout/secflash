"""Home and app summary: top 3 fixes across apps, a card per app with scores, open
issues, 30-day uptime strip and SSL days left, and recent events. One app's summary also says
what each Overview tile is based on (basis). Previews (short-lived children of an app) are left
out of Home: its apps, its top fixes and so its counts. The first-run checklist (each step ticked
from what is set up) and hiding it for yourself. "Alert delivery": whether a problem
would reach a person, line by line.

Uses: app.services (summary, tile_basis, first_run, alert_reach). Used by: app.main.
"""

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db, utcnow
from app.deps import current_user
from app.models import App, User
from app.routes.apps import apps_out, get_app
from app.schemas.findings import FindingOut
from app.services import alert_reach
from app.services.events import shown
from app.services.first_run import is_hidden, set_hidden, steps
from app.services.summary import app_summary, recent_events, top_fixes
from app.services.tile_basis import tile_basis

router = APIRouter(tags=["home"])


@router.get("/api/home")
def home(
    project_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    # Previews show under their parent on the Apps page, not as apps of their own here.
    q = (
        select(App)
        .options(selectinload(App.pages))
        .where(App.parent_id.is_(None))
        .order_by(App.name)
    )
    if project_id is not None:
        q = q.where(App.project_id == project_id)
    apps = list(db.scalars(q))
    names = {s.id: s.name for s in apps}
    fixes = []
    for f in top_fixes(db, project_id=project_id):
        out = FindingOut.model_validate(f)
        out.app_name = names.get(f.app_id, "")
        fixes.append(out.model_dump(mode="json"))
    return {
        "top_fixes": fixes,
        "apps": [
            {"app": out.model_dump(mode="json"), **app_summary(db, s)}
            for s, out in zip(apps, apps_out(db, apps), strict=True)
        ],
        "events": [
            e.model_dump(mode="json") for e in shown(db, recent_events(db, project_id=project_id))
        ],
    }


@router.get("/api/apps/{app_id}/summary")
def summary(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    app = get_app(db, app_id)
    return {**app_summary(db, app), "basis": tile_basis(db, app)}


class FirstRunStep(BaseModel):
    id: str
    title: str
    text: str
    done: bool
    # Where it is done in the dashboard.
    href: str
    # Keys and integrations: only an admin can do it.
    admin_only: bool


class FirstRun(BaseModel):
    steps: list[FirstRunStep]
    all_done: bool
    # This person hid the checklist (Home then leaves it out).
    hidden: bool


class FirstRunHide(BaseModel):
    hidden: bool


def _first_run(db: Session, user: User) -> FirstRun:
    items = [FirstRunStep.model_validate(s, from_attributes=True) for s in steps(db)]
    return FirstRun(steps=items, all_done=all(s.done for s in items), hidden=is_hidden(db, user))


@router.get("/api/home/first-run", response_model=FirstRun)
def first_run(db: Session = Depends(get_db), user: User = Depends(current_user)) -> FirstRun:
    """The first-run checklist: each step done or not, from what is really set up."""
    return _first_run(db, user)


@router.put("/api/home/first-run", response_model=FirstRun)
def hide_first_run(
    body: FirstRunHide, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> FirstRun:
    """Hide the checklist for yourself (hidden false shows it again). Anyone may; it changes
    nothing for the others."""
    set_hidden(db, user, body.hidden)
    db.commit()
    return _first_run(db, user)


class ReachLine(BaseModel):
    # channel, test, updates, backup, restore, unopened or site_watch.
    id: str
    title: str
    # waiting: nothing wrong, not proven yet. off: not set up or switched off. unknown: can't be
    # read on this system.
    state: Literal["ok", "attention", "waiting", "off", "unknown"]
    text: str
    # One time that reads after the text, as a date or as "3 hours ago".
    at: datetime | None
    at_style: Literal["date", "ago"] | None
    note: str
    # Where it is fixed; empty when this person can't change it.
    href: str


class Reach(BaseModel):
    all_ok: bool
    # What the block shrinks to when every line is fine.
    headline: str
    lines: list[ReachLine]


@router.get("/api/home/reach", response_model=Reach)
def reach(db: Session = Depends(get_db), user: User = Depends(current_user)) -> Reach:
    """Whether a problem would reach a person: the alert channels, the timed test alert, updates
    and backups on the box SecFlash runs on, unopened critical alerts and the site content watch.
    Anyone logged in may read it; it holds no address, key or secret."""
    found = alert_reach.reach(db, bool(user.is_admin), utcnow())
    return Reach.model_validate(found, from_attributes=True)
