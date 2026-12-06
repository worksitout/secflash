"""Reads one app's GitHub repo settings back from the newest GitHub check: each part's state (on,
off, unavailable on this repo, needs_permission) and the findings about that repo, with what's
marked as expected listed apart. Reading starts nothing and uses no token.

Uses: app.models (App, CloudCheck), app.services.expected_items, core.codes.
Used by: app.mcptools.apps.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App, CloudCheck
from app.services.expected_items import cloud_scope, split
from app.services.repo_hosts import github_repo
from core.codes import with_code

PROVIDER = "github"


def app_repo_settings(db: Session, app: App) -> dict[str, Any]:
    if not github_repo(app):  # no repo, or one on another host: these are GitHub's settings
        return {"state": "no_repo"}
    check = db.get(CloudCheck, PROVIDER)
    rows = (check.data or {}).get("repos") or [] if check else []
    row = next((r for r in rows if r.get("repo") == app.repo), None)
    if check is None or row is None:
        return {"repo": app.repo, "state": "not_checked"}
    place = f"github:{app.repo}"
    mine = [f for f in check.findings or [] if f.get("location") == place]
    shown, expected = split(db, cloud_scope(PROVIDER), mine)
    return {
        "repo": app.repo,
        "state": "checked",
        "checked_at": check.checked_at.isoformat() if check.checked_at else None,
        "private": row.get("private"),
        "default_branch": row.get("branch"),
        "parts": row.get("parts") or {},
        "findings": [with_code(f) for f in shown],
        "expected": [with_code(f) for f in expected],
    }
