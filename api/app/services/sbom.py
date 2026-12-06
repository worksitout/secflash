"""SBOMs: the code scan stores the newest CycloneDX SBOM of an app's repo (gzipped, one per app,
replacing the last), the dashboard downloads it and MCP get_app shows its counts.
Uses: app.models.AppSbom, app.services.app_kind.
Used by: worker.jobs.code_scan, app.routes.apps, app.mcptools.apps,
app.services.report_groups.
"""

import gzip
import json
from typing import Any

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppSbom
from app.services.app_kind import code_source

MAX_BYTES = 25_000_000  # raw JSON; a repo with a bigger SBOM keeps none


def download_path(app_id: int) -> str:
    return f"/api/apps/{app_id}/sbom"


def store(
    db: Session, app_id: int, repo: str, commit: str, doc: dict[str, Any], counts: tuple[int, int]
) -> bool:
    """Save doc as the app's SBOM. False (and nothing saved) when it is over MAX_BYTES."""
    raw = json.dumps(doc, separators=(",", ":")).encode()
    if len(raw) > MAX_BYTES:
        return False
    row = db.get(AppSbom, app_id) or AppSbom(app_id=app_id)
    row.created_at = utcnow()
    row.repo, row.commit = repo, commit
    row.packages, row.licenses = counts
    row.data = gzip.compress(raw, compresslevel=6)
    db.add(row)
    db.flush()
    return True


def _current(db: Session, app: App) -> AppSbom | None:
    """The stored SBOM, only while it is of the code the app has now: the repo it links, or its
    uploaded repo zip (an unlinked or changed repo's old list is never served)."""
    row = db.get(AppSbom, app.id)
    source = code_source(db, app)
    if row is None or not source or row.repo != source:
        return None
    return row


def read(db: Session, app: App) -> tuple[AppSbom, bytes] | None:
    """The app's SBOM row and its JSON, or None when no code scan made one for its repo."""
    row = _current(db, app)
    if row is None:
        return None
    return row, gzip.decompress(row.data)


def info(db: Session, app: App) -> dict[str, Any] | None:
    """Counts and where to download it, without the file."""
    row = _current(db, app)
    if row is None:
        return None
    return {
        "packages": row.packages,
        "licenses": row.licenses,
        "repo": row.repo,
        "commit": row.commit,
        "made_at": row.created_at.isoformat(),
        "download": download_path(app.id),
        "format": "CycloneDX JSON",
    }
