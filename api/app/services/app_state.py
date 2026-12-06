"""Approve a pending app, pause and resume one, and confirm an approval made over MCP: the one
place both the dashboard's buttons and the MCP danger-zone tool go through. Approving records
who did it and how (App.approved_via, approved_by, approved_token_id, approved_at): an approval
over MCP lets look-only scans start, but attack-style checks over MCP wait until an admin
confirms it in the dashboard (app.services.mcp_danger.attack_refusal).

Uses: app.models.App, app.services (actor, events, mcp_danger). Used by: app.routes
(app_state, mcp_approvals), app.mcptools.danger.
"""

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App
from app.services.actor import actor_id
from app.services.events import log_event
from app.services.mcp_danger import log_danger

# An MCP token acting through the danger zone: (token id, token name). None: a person.
Token = tuple[int, str] | None


class StateRefused(Exception):
    """Why the app's state can't change that way."""


def approve(db: Session, app: App, *, token: Token = None) -> None:
    """Let a pending app be scanned. In the dashboard an admin; over MCP a danger-zone token."""
    if app.status != "pending":
        raise StateRefused("app is not pending")
    app.status = "active"
    app.approved_via = "mcp" if token else "dashboard"
    app.approved_by = actor_id(db)
    app.approved_token_id = token[0] if token else None
    app.approved_at = utcnow()
    if token:
        log_danger(
            db,
            "app_approved",
            f"{app.name} approved",
            token=token,
            permission="manage",
            target=f"app {app.id}",
            app_id=app.id,
        )
    else:
        log_event(db, "app_approved", f"{app.name} approved", app_id=app.id, actor="user")
    db.flush()


def confirm(db: Session, app: App) -> None:
    """An admin, in the dashboard, stands behind an approval a token made over MCP."""
    if app.approved_via != "mcp":
        raise StateRefused("this app wasn't approved over MCP")
    app.approved_via = "dashboard"
    app.approved_by = actor_id(db)
    app.approved_at = utcnow()
    log_event(
        db,
        "app_approved",
        f"{app.name}: approval made over MCP confirmed",
        app_id=app.id,
        actor="user",
    )
    db.flush()


def pause(db: Session, app: App, *, token: Token = None) -> bool:
    """Pause an active app; False (and nothing changes) for any other."""
    if app.status != "active":
        return False
    app.status = "paused"
    if token:
        _log(db, app, "app_paused", "paused", token)
    db.flush()
    return True


def resume(db: Session, app: App, *, token: Token = None) -> bool:
    """Resume a paused app; False (and nothing changes) for any other."""
    if app.status != "paused":
        return False
    app.status = "active"
    if token:
        _log(db, app, "app_resumed", "resumed", token)
    db.flush()
    return True


def _log(db: Session, app: App, kind: str, done: str, token: tuple[int, str]) -> None:
    log_danger(
        db,
        kind,
        f"{app.name} {done}",
        token=token,
        permission="manage",
        target=f"app {app.id}",
        app_id=app.id,
    )
