"""Recent events (Home) and the Activity log, newest first: filter by app, project, kind, who
(actor: user, system or mcp), person (user_id: what they did and what their MCP tokens did) and
text; the people to filter by; the same log as a CSV or JSON download (GET /api/events/export).
Events of a deleted app stay, with app_id null and its name kept. People are named, never shown
by email (app.services.events.shown).

Uses: app.models.Event, app.services (assignment, events, exports). Used by: app.main.
"""

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import Event, User
from app.schemas.findings import Person
from app.schemas.scans import EventOut
from app.services.assignment import names
from app.services.events import shown
from app.services.exports import EVENT_COLUMNS, EXPORT_MAX, FILE_RESPONSES, ListFormat, list_file
from app.services.projects import in_project

router = APIRouter(prefix="/api/events", tags=["events"])


def event_query(
    app_id: int | None = None,
    project_id: int | None = None,
    kind: list[str] = Query(default=[]),
    actor: list[str] = Query(default=[]),
    user_id: list[int] = Query(default=[]),
    q: str = "",
) -> Select[Event]:
    """The log's filters as a query, newest first."""
    query = select(Event).order_by(Event.id.desc())
    if app_id is not None:
        query = query.where(Event.app_id == app_id)
    if project_id is not None:
        query = query.where(in_project(Event.app_id, project_id))
    if kind:
        query = query.where(Event.kind.in_(kind))
    if actor:
        query = query.where(Event.actor.in_(actor))
    if user_id:
        query = query.where(Event.user_id.in_(user_id))
    if q.strip():
        query = query.where(Event.message.ilike(f"%{q.strip()}%"))
    return query


@router.get("", response_model=list[EventOut])
def list_events(
    query: Select[Event] = Depends(event_query),
    limit: int = Query(default=50, le=500),
    offset: int = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[EventOut]:
    return shown(db, db.scalars(query.limit(limit).offset(offset)))


@router.get("/people", response_model=list[Person])
def people(db: Session = Depends(get_db), _: User = Depends(current_user)) -> list[Person]:
    """Everyone with an account, for the log's "Who" filter."""
    return [Person(id=i, name=n) for i, n in names(db).items()]


@router.get("/export", response_class=Response, responses=FILE_RESPONSES)
def export_events(
    format: ListFormat = "csv",
    query: Select[Event] = Depends(event_query),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> Response:
    """The log with the same filters, newest first, as a CSV or JSON file (at most 10,000)."""
    rows = [e.model_dump(mode="json") for e in shown(db, db.scalars(query.limit(EXPORT_MAX)))]
    return list_file(rows, EVENT_COLUMNS, format, "logs")
