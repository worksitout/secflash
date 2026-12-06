"""The routes of an app's Visuals page. Any logged-in user.
GET /api/apps/:id/visuals/paths?limit=: where request data travels in the app's code (open issues
with a data path) as entries, files passed through, kinds of call reached and the lines between
them; the worst 60 paths, or up to 200 for the zoomable canvas.
GET /api/apps/:id/visuals/folders?path=: what sits in one folder of the code, as blocks.
GET /api/apps/:id/visuals/open-issues?since=&until=: the open issues each report kept, in a frame.
GET /api/apps/:id/visuals/languages: the files the newest code scan read, per language.

Uses: app.schemas.visuals, app.services (visuals, visual_folders, visual_languages),
app.routes.apps (get_app).
Used by: app.main.
"""

from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.routes.apps import get_app
from app.schemas.visuals import CodeFolders, CodeRead, DataPaths, OpenIssuePoints
from app.services import visual_folders, visual_languages, visuals

router = APIRouter(tags=["visuals"])


@router.get("/api/apps/{app_id}/visuals/paths", response_model=DataPaths)
def data_paths(
    app_id: int,
    limit: Annotated[int, Query(ge=1, le=visuals.EDGE_MAX)] = visuals.EDGE_CAP,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return visuals.app_paths(db, get_app(db, app_id), limit)


@router.get("/api/apps/{app_id}/visuals/folders", response_model=CodeFolders)
def code_folders(
    app_id: int,
    path: Annotated[str, Query(max_length=1024, description="A folder; empty: the top")] = "",
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return visual_folders.app_folder_level(db, get_app(db, app_id), path)


@router.get("/api/apps/{app_id}/visuals/open-issues", response_model=OpenIssuePoints)
def open_issues(
    app_id: int,
    since: date | None = None,
    until: date | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    return visuals.open_issue_points(db, get_app(db, app_id), since, until)


@router.get("/api/apps/{app_id}/visuals/languages", response_model=CodeRead)
def code_read(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return visual_languages.app_code_read(db, get_app(db, app_id))
