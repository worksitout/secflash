"""Mark as expected for server audit and Cloud results (issues use PATCH /api/issues/{id}), and
bringing one back. Marking checks the item is in the scope's newest results. Members can do it, as
with issues; each change goes to Activity with the person.

Uses: app.models, app.services (events, expected_items), worker.jobs.cloud (PROVIDERS).
Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import CloudCheck, Server, ServerAudit, User
from app.services.events import log_event
from app.services.expected_items import mark, result_key, unmark
from worker.jobs.cloud import PROVIDERS

router = APIRouter(prefix="/api/expected", tags=["expected"])


class ExpectedChange(BaseModel):
    scope: str = Field(pattern=r"^(server:\d{1,9}|cloud:[a-z0-9_-]{1,32})$")
    check_id: str = Field(min_length=1, max_length=128)
    location: str = Field(default="", max_length=2048)
    # False brings it back.
    expected: bool = True


def _results(db: Session, scope: str) -> tuple[str, list[dict[str, Any]]]:
    """The name of what the scope is about and its newest results."""
    kind, _, ref = scope.partition(":")
    if kind == "server":
        server = db.get(Server, int(ref))
        if server is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such server")
        audit = db.scalar(
            select(ServerAudit)
            .where(ServerAudit.server_id == server.id, ServerAudit.status == "done")
            .order_by(ServerAudit.id.desc())
            .limit(1)
        )
        return server.name, audit.findings if audit else []
    info = PROVIDERS.get(ref)
    if info is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such provider")
    row = db.get(CloudCheck, ref)
    return info.name, row.findings if row else []


@router.post("")
def set_expected(
    body: ExpectedChange, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, bool]:
    name, results = _results(db, body.scope)
    key = (body.check_id, body.location)
    item = next((f for f in results if result_key(f) == key), None)
    if item is None and body.expected:
        raise HTTPException(422, "that result is not in the newest run")
    title = str((item or {}).get("title") or body.check_id)
    if body.expected:
        mark(db, body.scope, body.check_id, body.location)
        kind, verb = "result_marked_expected", "marked expected"
    else:
        unmark(db, body.scope, body.check_id, body.location)
        kind, verb = "result_brought_back", "brought back"
    data = {"scope": body.scope, "check_id": body.check_id, "location": body.location}
    log_event(db, kind, f"{title} on {name} {verb}", actor="user", data=data)
    db.commit()
    return {"expected": body.expected}
