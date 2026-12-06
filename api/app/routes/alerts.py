"""Alerts: the feed (what fired and when, with how often a repeated one fired; filter by app,
project, kind and unseen, paged with offset), mark one, some or all as seen, the unseen count
(per project, like the feed), and the test alert (app.services.alert_tests: every connected
channel, or one). Also what to alert on (admins): the groups of topics with their switches and
numbers, read, saved and reset to the defaults. An alert made for one person
(issue_assigned) shows in that person's feed and count only. Marking seen here also counts as
a person having looked at the alert (app.services.alert_confirm), so it isn't sent again.

Uses: app.models.Alert, app.services (alerts, alert_confirm, alert_tests, alert_topics, events,
projects).
Used by: app.main.
"""

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user, current_user
from app.models import Alert, App, User
from app.services import alert_confirm, alert_tests, alert_topics
from app.services.alerts import ALL_KINDS
from app.services.events import log_event
from app.services.projects import in_project

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    at: datetime
    app_id: int | None
    app_name: str = ""
    finding_id: int | None
    kind: str
    title: str
    message: str
    severity: str | None = None
    seen_at: datetime | None
    # How often it fired: the same alert again within a day is counted here, not listed again.
    repeats: int = 1
    last_seen_at: datetime | None = None
    delivery: dict[str, Any]
    # A person dealt with it: opened it here, or opened its issue.
    looked_at: datetime | None = None
    # How often it was sent again because nobody had, and when last.
    resends: int = 0
    resent_at: datetime | None = None


@router.get("", response_model=list[AlertOut])
def list_alerts(
    app_id: int | None = None,
    project_id: int | None = None,
    unseen: bool = False,
    kind: list[str] = Query(default=[]),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> list[AlertOut]:
    q = select(Alert).order_by(Alert.id.desc()).limit(limit).offset(offset)
    for cond in _filters(me, app_id, project_id, unseen, kind):
        q = q.where(cond)
    names = {i: n for i, n in db.execute(select(App.id, App.name)).all()}
    out = []
    for a in db.scalars(q):
        o = AlertOut.model_validate(a)
        o.app_name = names.get(a.app_id or 0, "")
        out.append(o)
    return out


def _filters(
    me: User, app_id: int | None, project_id: int | None, unseen: bool, kind: list[str]
) -> list[Any]:
    """The WHERE parts shared by the feed, the unseen count and Mark all seen."""
    out: list[Any] = [or_(Alert.user_id.is_(None), Alert.user_id == me.id)]
    if app_id is not None:
        out.append(Alert.app_id == app_id)
    if project_id is not None:
        out.append(in_project(Alert.app_id, project_id))
    if unseen:
        out.append(Alert.seen_at.is_(None))
    if kind:
        out.append(Alert.kind.in_(kind))
    return out


@router.get("/kinds")
def alert_kinds(_: User = Depends(current_user)) -> list[str]:
    return ALL_KINDS


class TopicNumber(BaseModel):
    key: str
    value: int
    default: int
    low: int
    high: int
    before: str
    after: str


class TopicOut(BaseModel):
    id: str
    label: str
    on: bool
    default_on: bool
    number: TopicNumber | None


class TopicGroup(BaseModel):
    id: str
    label: str
    topics: list[TopicOut]


class TopicsOut(BaseModel):
    groups: list[TopicGroup]


class TopicsIn(BaseModel):
    on: list[str] = Field(max_length=100)
    numbers: dict[str, int] = Field(default_factory=dict)


@router.get("/topics", response_model=TopicsOut)
def read_topics(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, Any]:
    """What to alert on: every group and topic, which are on, and the numbers."""
    return alert_topics.overview(db)


@router.put("/topics", response_model=TopicsOut)
def save_topics(
    body: TopicsIn, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, Any]:
    try:
        alert_topics.save(db, set(body.on), body.numbers)
    except alert_topics.TopicsInvalid as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    log_event(db, "settings_changed", "What to alert on was changed", actor="user")
    db.commit()
    return alert_topics.overview(db)


@router.post("/topics/reset", response_model=TopicsOut)
def reset_topics(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, Any]:
    """Every topic and number back to what a new install has. Channels and their rules stay."""
    alert_topics.reset(db)
    log_event(db, "settings_changed", "What to alert on was reset to the defaults", actor="user")
    db.commit()
    return alert_topics.overview(db)


@router.get("/unseen-count")
def unseen_count(
    project_id: int | None = None,
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> dict[str, int]:
    """Unseen alerts, in one project when given (the sidebar badge follows the project switcher)."""
    q = select(func.count()).select_from(Alert)
    for cond in _filters(me, None, project_id, True, []):
        q = q.where(cond)
    return {"count": int(db.scalar(q) or 0)}


@router.post("/{alert_id}/seen", response_model=AlertOut)
def mark_seen(
    alert_id: int, db: Session = Depends(get_db), me: User = Depends(current_user)
) -> Alert:
    a = db.get(Alert, alert_id)
    if a is None or a.user_id not in (None, me.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such alert")
    a.seen_at = a.seen_at or utcnow()
    alert_confirm.look(db, [a.id], me.id)
    db.commit()
    db.refresh(a)
    return a


class SeenMany(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)


@router.post("/seen", status_code=200)
def mark_many_seen(
    body: SeenMany, db: Session = Depends(get_db), me: User = Depends(current_user)
) -> dict[str, int]:
    """Mark the picked alerts seen (the Alerts page's bulk action). Says how many changed."""
    res = db.execute(
        update(Alert)
        .where(
            Alert.id.in_(body.ids),
            Alert.seen_at.is_(None),
            or_(Alert.user_id.is_(None), Alert.user_id == me.id),
        )
        .values(seen_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    n = int(getattr(res, "rowcount", 0) or 0)
    mine = select(Alert.id).where(
        Alert.id.in_(body.ids), or_(Alert.user_id.is_(None), Alert.user_id == me.id)
    )
    alert_confirm.look(db, list(db.scalars(mine)), me.id)
    if n:
        log_event(db, "alerts_seen", f"{n} alert{'s' if n != 1 else ''} marked seen", actor="user")
    db.commit()
    return {"changed": n}


@router.post("/seen-all", status_code=204)
def mark_all_seen(
    app_id: int | None = None,
    project_id: int | None = None,
    kind: list[str] = Query(default=[]),
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> None:
    """Mark every unseen alert seen, or only those the list shows (same app, project and kinds)."""
    stmt = update(Alert).values(seen_at=utcnow()).execution_options(synchronize_session=False)
    ids = select(Alert.id)
    for cond in _filters(me, app_id, project_id, True, kind):
        stmt, ids = stmt.where(cond), ids.where(cond)
    shown = list(db.scalars(ids))
    db.execute(stmt)
    alert_confirm.look(db, shown, me.id)
    db.commit()


@router.post("/test", response_model=AlertOut, status_code=201)
def send_test(
    channel: Literal[
        "email",
        "ntfy",
        "telegram",
        "webhook",
        "slack",
        "discord",
        "teams",
        "matrix",
        "googlechat",
        "pagerduty",
    ]
    | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(admin_user),
) -> Alert:
    """A test alert through every channel that is set up, or through `channel` only. One to
    every channel starts the timer of the timed test over."""
    a = alert_tests.send_now(db, channel)
    db.commit()
    return a
