"""A leaked key found in several places is one finding, where older versions stored one per place.
Before a scan saves a key's finding for the first time, the rows of its places are merged into
it: the oldest row takes the key's fingerprint and location and keeps its history, notes, status
and assignee, and the other rows are removed. Their notes, tracker issues and alerts move to the
kept row first; their own history goes with them (the database cascades). It writes no event and
raises no alert, so the change of shape never reads as "fixed" or "new".
Uses: app.models, core.findings, core.secret_places.
Used by: worker.jobs.code_scan, just before it saves.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Finding, FindingNote, GithubIssue
from core.findings import SEVERITY_RANK, FindingIn, FindingStatus, Severity
from core.secret_places import places

PlaceKey = tuple[Any, Any, Any]


def _key(place: dict[str, Any]) -> PlaceKey:
    return place.get("file"), place.get("line"), place.get("commit")


def adopt_places(db: Session, app: App, source: str, items: list[FindingIn]) -> int:
    """For each item that lists places and has no row yet: merge the stored rows of the same
    check whose evidence names one of those places (file, line and commit) into one row with the
    item's fingerprint. Rows this run reports themselves are left alone. Returns how many rows
    were removed."""
    reported = {item.fingerprint(app.id) for item in items}
    removed = 0
    for item in items:
        if not isinstance(item.evidence.get("places"), list):
            continue
        fp = item.fingerprint(app.id)
        if db.scalar(select(Finding.id).where(Finding.fingerprint == fp)) is not None:
            continue
        wanted = {_key(p) for p in places(item.evidence)}
        q = (
            select(Finding)
            .where(
                Finding.app_id == app.id,
                Finding.source == source,
                Finding.check_id == item.check_id,
            )
            .order_by(Finding.first_seen, Finding.id)
        )
        rows = [
            f
            for f in db.scalars(q)
            if f.fingerprint not in reported and _key(f.evidence or {}) in wanted
        ]
        if not rows:
            continue
        keeper, rest = rows[0], rows[1:]
        _merge(db, app, keeper, rest)
        keeper.fingerprint = fp
        keeper.location = item.location
        reported.add(fp)
        removed += len(rest)
    db.flush()
    return removed


def _merge(db: Session, app: App, keeper: Finding, rest: list[Finding]) -> None:
    rows = [keeper, *rest]
    if keeper.status != FindingStatus.open and any(f.status == FindingStatus.open for f in rest):
        # One of its places was open: the key is.
        keeper.status = FindingStatus.open
        keeper.fixed_at = None
        keeper.manual_fixed = False
        keeper.ignored_reason = ""
        keeper.snoozed_until = None
        keeper.snooze_reason = ""
    # The worst of them, so the save that follows doesn't read the merge as "got worse".
    keeper.severity = max((f.severity for f in rows), key=lambda s: SEVERITY_RANK[Severity(s)])
    keeper.last_seen = max(f.last_seen for f in rows)
    if keeper.assignee_id is None:
        keeper.assignee_id = next((f.assignee_id for f in rest if f.assignee_id), None)
    if not rest:
        return
    gone = {f.id for f in rest}
    for note in db.scalars(select(FindingNote).where(FindingNote.finding_id.in_(gone))):
        note.finding_id = keeper.id
    # One tracker issue per finding per place it lives in: the first of each moves along.
    taken = set(db.scalars(select(GithubIssue.repo).where(GithubIssue.finding_id == keeper.id)))
    issues = select(GithubIssue).where(GithubIssue.finding_id.in_(gone)).order_by(GithubIssue.id)
    for issue in db.scalars(issues):
        if issue.repo not in taken:
            issue.finding_id = keeper.id
            taken.add(issue.repo)
    for alert in db.scalars(select(Alert).where(Alert.app_id == app.id)):
        if alert.finding_id in gone:
            alert.finding_id = keeper.id
        if gone.intersection(alert.finding_ids or []):
            ids = [keeper.id if i in gone else i for i in alert.finding_ids]
            alert.finding_ids = list(dict.fromkeys(ids))
    db.flush()
    for f in rest:
        db.delete(f)
    db.flush()
