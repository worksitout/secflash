"""The Cloud area: each hosting integration, whether it's connected (never its token) and its newest
result, each finding with its kind (cloud_kinds: the page lists one row per kind), with what's
marked as expected listed apart from its findings, the parts that couldn't be read named, and what
the check found in the account that could be an app or a server (Find your apps). Starting a
check, which runs on the job queue. Adding ticked addresses as apps: admins only, dashboard only,
through the same path as Add app, and it starts no scan. Also what each app's repo uses (the repo
scan), which runs in its code scan. And the page's one read, the four groups (setup files,
containers, account settings, servers), each with its state and rows.

Uses: app.models.CloudCheck, app.schemas (apps, cloud, cloud_overview, repo_scan), app.routes
(apps: create_site_app; servers: listed_servers), app.services (cloud_found, cloud_kinds,
cloud_overview, expected_items, limits, repo_scan, settings), worker.jobs.cloud.
Used by: app.main, app.mcptools.servers.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import CloudCheck, User
from app.routes.apps import create_site_app
from app.routes.servers import listed_servers
from app.schemas.apps import AppCreate
from app.schemas.cloud import FoundImport, FoundImported, FoundPick
from app.schemas.cloud_overview import CloudOverview
from app.schemas.repo_scan import RepoScanOut
from app.services import cloud_found, cloud_overview
from app.services.app_lookup import AppTaken
from app.services.cloud_kinds import with_kind
from app.services.expected_items import cloud_scope, split
from app.services.limits import LimitReached
from app.services.repo_scan import repo_scans
from app.services.settings import is_set
from core.codes import with_code
from worker.jobs.cloud import PROVIDERS
from worker.jobs.cloud.run import start_check

router = APIRouter(prefix="/api/cloud", tags=["cloud"])
# Kept in a check's data for the worker alone (the settings it compares with the next check), or
# sent under a key of its own (what it found in the account).
OWN_NOTES = ("watch", "found")
NOT_LISTED = "That address isn't in the account's newest check. Run the check again."


def _skipped(row: CloudCheck | None) -> list[dict[str, str]]:
    """The parts of the newest check that couldn't be read, with the permission each needs
    (empty when it failed for another reason)."""
    parts = (row.data or {}).get("skipped") or [] if row else []
    return [{"check": str(p.get("check", "")), "needs": str(p.get("needs", ""))} for p in parts]


def _seen(row: CloudCheck | None) -> dict[str, Any]:
    """What the check saw beyond its findings, without the notes it keeps for itself."""
    data = (row.data or {}) if row else {}
    return {key: value for key, value in data.items() if key not in OWN_NOTES}


def cloud_summary(db: Session) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for provider, info in PROVIDERS.items():
        row = db.get(CloudCheck, provider)
        connected = is_set(db, info.secret)
        findings = cloud_found.still_missing(db, row.findings if row else [])
        shown, expected = split(db, cloud_scope(provider), findings)
        out.append(
            {
                "provider": provider,
                "name": info.name,
                "hosting": info.hosting,
                "connected": connected,
                "status": row.status if row else None,
                "error": row.error if row else "",
                "checked_at": row.checked_at.isoformat() if row and row.checked_at else None,
                "findings": [with_kind(f) for f in shown],
                "expected": [with_code(f) for f in expected],
                "skipped": _skipped(row),
                "data": _seen(row),
                "found": cloud_found.entries(db, row) if connected else [],
            }
        )
    return out


@router.get("")
def list_cloud(
    db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[dict[str, Any]]:
    return cloud_summary(db)


@router.get("/overview", response_model=CloudOverview)
def read_overview(
    project_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    """The Cloud page's four groups. project_id narrows the two repo groups to that project's
    apps; accounts and servers belong to the whole install."""
    return cloud_overview.overview(db, project_id, cloud_summary(db), listed_servers(db))


@router.get("/repos", response_model=list[RepoScanOut])
def list_repo_scans(
    project_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[dict[str, Any]]:
    return repo_scans(db, project_id)


def _import_one(db: Session, pick: FoundPick, project_id: int | None) -> FoundImported:
    """Adds one ticked address as an app, or says why not. Only an address the provider's newest
    check lists can be added, and it goes through every check Add app makes."""
    info = PROVIDERS.get(pick.provider)
    connected = info is not None and is_set(db, info.secret)
    entry = cloud_found.lookup(db, pick.provider, pick.address) if connected else None
    app_id, error = None, ""
    if entry is None:
        error = NOT_LISTED
    else:
        new = AppCreate(url=entry["address"], name=entry["name"], project_id=project_id)
        try:
            app_id = create_site_app(db, new).id
        except HTTPException as exc:
            error = str(exc.detail)
        except (LimitReached, AppTaken) as exc:  # one refused address never fails the others
            error = str(exc)
    return FoundImported(provider=pick.provider, address=pick.address, app_id=app_id, error=error)


@router.post("/import", response_model=list[FoundImported])
def import_found(
    body: FoundImport, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> list[FoundImported]:
    return [_import_one(db, pick, body.project_id) for pick in body.items]


@router.post("/{provider}/check", status_code=status.HTTP_202_ACCEPTED)
def run_check(
    provider: str, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, bool]:
    info = PROVIDERS.get(provider)
    if info is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such provider")
    if not is_set(db, info.secret):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Connect {info.name} first.")
    start_check(db, provider)
    db.commit()
    return {"queued": True}
