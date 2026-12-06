"""Projects: list (with how many apps each has and whether the caller pinned it), the numbers
of the Projects list, create, change (name, description, colour), pin, delete.

Anyone logged in may add a project and change its name, description and colour (labels and
grouping only, like an app's name). A pin is the caller's own: the project their dashboard opens
on, one per person. Deleting a project moves it to Trash with its apps (app.services.trash); the
last project can't be deleted, so every app always has a project. Deleting one is admin only.
Uses: app.models, app.services (events, trash, project_stats). Used by: app.main.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import App, Project, User
from app.schemas.projects import COLORS, ProjectCreate, ProjectOut, ProjectStats, ProjectUpdate
from app.services.events import log_event
from app.services.project_stats import project_stats
from app.services.trash import TrashRefused, trash_project
from app.visibility import INCLUDE_TRASHED

router = APIRouter(prefix="/api/projects", tags=["projects"])


def _counts(db: Session) -> dict[int, int]:
    # Previews don't count as apps of the project (they show under their parent).
    rows = db.execute(
        select(App.project_id, func.count()).where(App.parent_id.is_(None)).group_by(App.project_id)
    )
    return dict(rows.all())


def _out(project: Project, counts: dict[int, int], user: User) -> ProjectOut:
    out = ProjectOut.model_validate(project)
    out.app_count = counts.get(project.id, 0)
    out.pinned = user.pinned_project_id == project.id
    return out


def _all(db: Session, user: User) -> list[ProjectOut]:
    counts = _counts(db)
    return [_out(p, counts, user) for p in db.scalars(select(Project).order_by(Project.name))]


def _get(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such project")
    return project


def _unique(db: Session, name: str, skip_id: int | None = None) -> str:
    name = name.strip()
    if not name:
        raise HTTPException(422, "a project needs a name")
    q = select(Project).where(func.lower(Project.name) == name.lower())
    clash = db.scalar(q.execution_options(**{INCLUDE_TRASHED: True}))
    if clash is not None and clash.id != skip_id:
        where = " (it is in Trash)" if clash.deleted_at is not None else ""
        raise HTTPException(status.HTTP_409_CONFLICT, f"a project with this name exists{where}")
    return name


@router.get("", response_model=list[ProjectOut])
def list_projects(
    db: Session = Depends(get_db), user: User = Depends(current_user)
) -> list[ProjectOut]:
    return _all(db, user)


@router.get("/stats", response_model=list[ProjectStats])
def list_project_stats(
    db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[ProjectStats]:
    """Per project: open issues by severity, the 30-day uptime of its websites and when its
    newest report finished. Apart from the list, which every page asks for: this one reads
    uptime, one request per website."""
    return project_stats(db)


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(
    body: ProjectCreate, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> ProjectOut:
    project = Project(name=_unique(db, body.name), description=body.description.strip())
    db.add(project)
    db.flush()
    project.color = body.color or COLORS[project.id % len(COLORS)]
    log_event(db, "project_added", f"Project {project.name} added", actor="user")
    db.commit()
    return _out(project, {}, user)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: int,
    body: ProjectUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> ProjectOut:
    """Change the name, the description or the colour; a field left out stays as it is."""
    project = _get(db, project_id)
    if body.name is not None:
        project.name = _unique(db, body.name, skip_id=project.id)
    if body.description is not None:
        project.description = body.description.strip()
    if body.color is not None:
        project.color = body.color
    db.commit()
    return _out(project, _counts(db), user)


@router.put("/{project_id}/pin", response_model=list[ProjectOut])
def pin_project(
    project_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> list[ProjectOut]:
    """Pin the project for the caller: their dashboard opens on it. It takes the place of the
    one they had pinned. 404 for a project in Trash."""
    user.pinned_project_id = _get(db, project_id).id
    db.commit()
    return _all(db, user)


@router.delete("/{project_id}/pin", response_model=list[ProjectOut])
def unpin_project(
    project_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> list[ProjectOut]:
    """Take the caller's pin off this project. No error when it isn't the one they pinned."""
    if user.pinned_project_id == project_id:
        user.pinned_project_id = None
        db.commit()
    return _all(db, user)


@router.delete("/{project_id}", status_code=204)
def delete_project(
    project_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> None:
    try:
        trash_project(db, _get(db, project_id))
    except TrashRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
