"""Writes events to the log behind Home's "recent events" and Settings → Logs. Each event keeps
its app's name, so the log still names an app after it is deleted, and the person who did it: the
one passed in, else the person acting on this database session (app.services.actor: the logged-in
user, or over MCP the token's creator) for events by a person or an MCP token.
A person is stored and shown by name or "User <id>", never by email (app.services.actor). Rows
from before that stored the email: shown() names their person as they are called now.

Uses: app.models (Event, App, User), app.schemas.scans.EventOut, app.services.actor. Used by:
app.services.findings, app.services.scans, app.routes, app.mcptools.activity.
"""

from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Event, User
from app.schemas.scans import EventOut
from app.services.actor import actor_of, person_name

REMOVED = "Removed user"


def log_event(
    db: Session,
    kind: str,
    message: str,
    *,
    app_id: int | None = None,
    actor: str = "system",
    data: dict[str, Any] | None = None,
    user: User | None = None,
) -> Event:
    app = db.get(App, app_id) if app_id is not None else None
    user_id, user_name = None, ""
    if user is not None:
        user_id, user_name = user.id, person_name(user)
    elif actor in ("user", "mcp") and (who := actor_of(db)) is not None:
        user_id, user_name = who.user_id, who.name
    ev = Event(
        kind=kind,
        message=message,
        app_id=app_id,
        app_name=app.name if app else "",
        actor=actor,
        user_id=user_id,
        user_name=user_name,
        data=data or {},
    )
    db.add(ev)
    db.flush()
    return ev


def shown(db: Session, events: Iterable[Event]) -> list[EventOut]:
    """Events as every reader gets them (the log, Home, the export, MCP): the person by the name
    they have now, and no account's email in the message. Rows written before names existed hold
    the email in both; someone whose account is gone reads "Removed user"."""
    people = list(db.scalars(select(User)))
    names = {u.id: person_name(u) for u in people}
    out = []
    for event in events:
        row = EventOut.model_validate(event)
        if row.user_id in names:
            row.user_name = names[row.user_id]
        elif "@" in row.user_name:
            row.user_name = REMOVED
        if "@" in row.message:
            for user in people:
                row.message = row.message.replace(user.email, names[user.id])
        out.append(row)
    return out
