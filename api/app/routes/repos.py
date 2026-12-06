"""The repos each connected host's token can read (GitHub, GitLab, Bitbucket), for the repo
pickers: one entry per host, with its repos or with why they couldn't be listed. Nothing here
returns a token or the address's secret parts.

Uses: app.services.repo_hosts. Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.services.repo_hosts import all_repos

router = APIRouter(prefix="/api/repos", tags=["repos"])


class RepoOut(BaseModel):
    host: str
    full_name: str
    default_branch: str = "main"
    private: bool = False
    homepage: str = ""
    empty: bool = False


class HostReposOut(BaseModel):
    host: str
    name: str
    connected: bool
    error: str | None = None
    repos: list[RepoOut] = []


@router.get("", response_model=list[HostReposOut])
def repos(db: Session = Depends(get_db), _: User = Depends(current_user)) -> list[dict[str, Any]]:
    return all_repos(db)
