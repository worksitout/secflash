"""Reads the repo scan back: per app, the services its newest code scan found, with whether SecFlash
has each one connected, and the suggestions it didn't cover. Names and suggestions come from the
lists at read time, so a better wording reaches old results; the result only holds ids and paths.
A result of another repo (the app's repo changed since) counts as not scanned. Connected means the
account's token is set, not that this repo's project is inside that account: the token isn't
used here.

Uses: app.models, app.services (app_kind, check_results, settings), core.repo_scan,
worker.jobs.cloud.
Used by: app.routes.cloud, app.mcptools.apps.
"""

from dataclasses import asdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App
from app.services.app_kind import has_zip_code
from app.services.check_results import latest_result
from app.services.settings import is_set
from core.repo_scan.catalogue import CATEGORIES, SERVICES
from core.repo_scan.gaps import GAPS
from core.uploads import LABEL, REPO_ZIP
from worker.jobs.cloud import PROVIDERS

SOURCE = "code_scan"
BY_ID = {s.id: s for s in SERVICES}


def _uses(db: Session, found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {f["id"]: f["seen_in"] for f in found}
    out = []
    for service in SERVICES:  # catalogue order keeps a category together
        if service.id not in seen:
            continue
        link = service.integration
        connected = link is not None and is_set(db, PROVIDERS[link].secret)
        out.append(
            {
                "id": service.id,
                "name": service.name,
                "category": CATEGORIES[service.category],
                "integration": link,
                "connected": connected,
                "seen_in": seen[service.id],
            }
        )
    return out


def _could_add(covered: list[str]) -> list[dict[str, Any]]:
    return [
        {
            "id": gap.id,
            "title": gap.title,
            "why": gap.why,
            "options": [asdict(option) for option in gap.options],
        }
        for gap in GAPS
        if gap.id not in covered
    ]


def app_repo_scan(db: Session, app: App) -> dict[str, Any]:
    # An app made from an uploaded repo zip has code and no repo: its scan says what it uses too.
    zipped = has_zip_code(db, app)
    name = LABEL[REPO_ZIP] if zipped else app.repo
    out: dict[str, Any] = {
        "app_id": app.id,
        "app_name": app.name,
        "repo": name,
        "repo_host": app.repo_host or "github",
    }
    if not name:
        return {**out, "state": "no_repo"}
    row = latest_result(db, app.id, SOURCE)
    data = row.data if row else {}
    stack = data.get("repo_scan")
    if row is None or stack is None or data.get("repo") != app.repo:
        return {**out, "state": "not_scanned"}
    return {
        **out,
        "state": "scanned",
        "scanned_at": row.at.isoformat(),
        "commit": data.get("commit"),
        "uses": _uses(db, stack.get("services", [])),
        "could_add": _could_add(stack.get("covered", [])),
    }


def repo_scans(db: Session, project_id: int | None = None) -> list[dict[str, Any]]:
    """Every app, previews aside: they share their parent's repo."""
    q = select(App).where(App.parent_id.is_(None)).order_by(App.name)
    if project_id is not None:
        q = q.where(App.project_id == project_id)
    return [app_repo_scan(db, app) for app in db.scalars(q)]
