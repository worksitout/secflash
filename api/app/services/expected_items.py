"""Mark as expected for results that aren't findings rows. Server audit and Cloud findings are JSON
lists rebuilt on each run, so a mark is kept by what the item is (scope, check_id, location) and
applied whenever the list is read: split() parts a list into what's shown and what's expected, and
the alerts for new items skip what marked() returns. A mark outlives a run that doesn't see the
item, so it stays hidden if it turns up again.

Detections use the same marks (detection_scope): one that is marked stays quiet when the same
thing is seen again.

Uses: app.models.ExpectedItem. Used by: app.routes (expected, servers, cloud),
app.services (server_audits, detections), app.mcptools.servers, worker.jobs.cloud.run,
worker.jobs.detect.run.
"""

import hashlib
from collections.abc import Iterable
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import ExpectedItem

Result = dict[str, Any]


def server_scope(server_id: int) -> str:
    return f"server:{server_id}"


def cloud_scope(provider: str) -> str:
    return f"cloud:{provider}"


def detection_scope(server_id: int) -> str:
    return f"detect:{server_id}"


def result_key(f: Result) -> tuple[str, str]:
    """What one result is, across runs."""
    return (str(f.get("check_id", "")), str(f.get("location", "")))


def _fingerprint(scope: str, check_id: str, location: str) -> str:
    return hashlib.sha256(f"{scope}|{check_id}|{location}".encode()).hexdigest()


def marked(db: Session, scope: str) -> set[tuple[str, str]]:
    rows = db.execute(
        select(ExpectedItem.check_id, ExpectedItem.location).where(ExpectedItem.scope == scope)
    )
    return {(check_id, location) for check_id, location in rows}


def split(db: Session, scope: str, results: Iterable[Result]) -> tuple[list[Result], list[Result]]:
    """(shown, expected): one list of results parted by the marks on this scope."""
    keys = marked(db, scope)
    shown: list[Result] = []
    expected: list[Result] = []
    for f in results:
        (expected if result_key(f) in keys else shown).append(f)
    return shown, expected


def mark(db: Session, scope: str, check_id: str, location: str) -> None:
    fp = _fingerprint(scope, check_id, location)
    if db.scalar(select(ExpectedItem.id).where(ExpectedItem.fingerprint == fp)) is None:
        db.add(ExpectedItem(fingerprint=fp, scope=scope, check_id=check_id, location=location))
        db.flush()


def unmark(db: Session, scope: str, check_id: str, location: str) -> None:
    fp = _fingerprint(scope, check_id, location)
    db.execute(delete(ExpectedItem).where(ExpectedItem.fingerprint == fp))


def clear(db: Session, scope: str) -> None:
    """Drop every mark on a scope (its server was removed)."""
    db.execute(delete(ExpectedItem).where(ExpectedItem.scope == scope))
