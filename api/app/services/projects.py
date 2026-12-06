"""Project helpers: the default project new apps land in, and a filter that limits any
app-linked table (findings, scans, alerts, events) to one project's apps.

Uses: app.models, app.services.events. Used by: app.routes (apps, projects, issues, scans,
alerts, events, home), app.services.trash.
"""

from typing import Any

from sqlalchemy import ColumnElement, select
from sqlalchemy.orm import Session

from app.models import App, Event, Project
from app.services.events import log_event

DEFAULT_NAME = "My apps"


def default_project(db: Session) -> Project:
    """The oldest project; creates "My apps" when there is none yet."""
    project = db.scalar(select(Project).order_by(Project.id).limit(1))
    if project is None:
        project = Project(name=DEFAULT_NAME)
        db.add(project)
        db.flush()
    return project


def in_project(app_id_column: Any, project_id: int) -> ColumnElement[bool]:
    """WHERE clause: rows whose app is in this project."""
    return app_id_column.in_(select(App.id).where(App.project_id == project_id))


def remove_project(
    db: Session, project: Project, *, actor: str = "user", why: str = "removed"
) -> Event:
    """Delete a project that has no apps left. Logged first."""
    event = log_event(db, "project_removed", f"Project {project.name} {why}", actor=actor)
    db.delete(project)
    db.flush()
    return event
