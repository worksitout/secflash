"""Shapes for the repo scan: per app, what its repo uses and what we didn't find. A suggestion
has no severity on purpose: it is not an issue.

Uses: pydantic. Used by: app.routes.cloud, app.services.repo_scan.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class RepoServiceOut(BaseModel):
    id: str
    name: str
    category: str
    integration: str | None = None
    connected: bool
    seen_in: list[str]


class RepoOptionOut(BaseModel):
    name: str
    url: str
    note: str
    free: bool


class RepoSuggestionOut(BaseModel):
    id: str
    title: str
    why: str
    options: list[RepoOptionOut]


class RepoScanOut(BaseModel):
    app_id: int
    app_name: str
    repo: str | None
    repo_host: str = "github"  # github, gitlab or bitbucket
    state: Literal["no_repo", "not_scanned", "scanned"]
    scanned_at: datetime | None = None
    commit: str | None = None
    uses: list[RepoServiceOut] = []
    could_add: list[RepoSuggestionOut] = []
