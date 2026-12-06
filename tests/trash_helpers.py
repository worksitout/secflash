"""Shared setup for the Trash and Archive tests: an admin, apps with issues and reports, and the
names the leak walk looks for.

Uses: tests.helpers, tests.mcp_helpers, app.models. Used by: tests/test_trash*, test_archive.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Scan
from core.findings import Severity
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _findings


def admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def add_app(c: TestClient, name: str, project_id: int | None = None) -> int:
    """An app at https://<name>.example with the name `name`; returns its id."""
    body: dict[str, object] = {"url": f"https://{name}.example", "name": name}
    if project_id is not None:
        body["project_id"] = project_id
    r = c.post("/api/apps", json=body)
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def add_project(c: TestClient, name: str) -> int:
    r = c.post("/api/projects", json={"name": name})
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def with_history(db: Session, app_id: int) -> int:
    """A finished report with one issue for the app; returns the report's id."""
    _findings(db, app_id, [Severity.critical])
    newest = select(Scan.id).where(Scan.app_id == app_id).order_by(Scan.id.desc()).limit(1)
    return int(db.scalars(newest).one())


def row(db: Session, model: type[App] | type[Scan], row_id: int) -> App | Scan | None:
    """A row whatever state it is in (the test session sees Trash and Archive on request)."""
    db.expire_all()  # the API changed it in another session
    return db.get(
        model, row_id, execution_options={"include_trashed": True, "include_archived": True}
    )
