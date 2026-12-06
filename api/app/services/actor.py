"""Who is acting in a database session: the logged-in person (set by app.deps.current_user) or,
over MCP, the person who created the calling token (set by app.mcptools.common.run_db). Kept on
the session's `info`, so the services that log events and start scans name that person without
every caller passing them along. Worker sessions have none (the system acts).
A person is named by the name they set under Account, else "User <id>": never by email
(person_name), in what is stored and in what is shown.

Uses: SQLAlchemy Session.info. Used by: app.deps, app.mcptools.common, app.services (events,
scans, assignment, trash, mcp_oauth), app.routes, app.security.ratelimit.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from app.models import User

KEY = "secflash_actor"


@dataclass(frozen=True)
class Actor:
    user_id: int
    name: str
    is_admin: bool


def person_name(user: "User") -> str:
    return user.name or f"User {user.id}"


def set_actor(db: Session, user_id: int, name: str, is_admin: bool) -> None:
    db.info[KEY] = Actor(user_id, name, is_admin)


def actor_of(db: Session) -> Actor | None:
    found = db.info.get(KEY)
    return found if isinstance(found, Actor) else None


def actor_id(db: Session) -> int | None:
    found = actor_of(db)
    return found.user_id if found else None
