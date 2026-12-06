"""GitHub: the repos the saved token can read, for the repo picker in App settings.

Uses: app.services.github. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.services.github import GitHubError, list_repos, token

router = APIRouter(prefix="/api/github", tags=["github"])


@router.get("/repos")
def repos(db: Session = Depends(get_db), _: User = Depends(current_user)) -> list[dict[str, Any]]:
    try:
        return list_repos(token(db))
    except GitHubError as exc:
        raise HTTPException(400, str(exc)) from exc
