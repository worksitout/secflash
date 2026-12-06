"""Integrations: the Test buttons for the Google key, the outside heartbeat, GitHub, Linear, Jira,
Plane and Asana. Saving keys goes through /api/settings; alert channels test through
POST /api/alerts/test?channel=.

Admins only. Uses: app.services.integrations. Used by: app.main.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.services.integrations import (
    test_github,
    test_github_issues,
    test_google_key,
    test_heartbeat,
    test_repo_host,
    test_tracker,
)

router = APIRouter(prefix="/api/integrations", tags=["integrations"])


class CheckOut(BaseModel):
    name: str
    ok: bool
    message: str


class TestOut(BaseModel):
    ok: bool
    message: str
    checks: list[CheckOut]


@router.post("/google/test", response_model=TestOut)
def google_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_google_key(db)


@router.post("/heartbeat/test", response_model=TestOut)
def heartbeat_test(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, object]:
    return test_heartbeat(db)


@router.post("/github/test", response_model=TestOut)
def github_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_github(db)


@router.post("/github-issues/test", response_model=TestOut)
def github_issues_test(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, object]:
    return test_github_issues(db)


@router.post("/linear/test", response_model=TestOut)
def linear_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_tracker(db, "linear")


@router.post("/jira/test", response_model=TestOut)
def jira_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_tracker(db, "jira")


@router.post("/plane/test", response_model=TestOut)
def plane_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_tracker(db, "plane")


@router.post("/asana/test", response_model=TestOut)
def asana_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_tracker(db, "asana")


@router.post("/gitlab/test", response_model=TestOut)
def gitlab_test(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> dict[str, object]:
    return test_repo_host(db, "gitlab")


@router.post("/bitbucket/test", response_model=TestOut)
def bitbucket_test(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> dict[str, object]:
    return test_repo_host(db, "bitbucket")
