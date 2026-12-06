"""Changes issues by hand: ignore (with a reason), mark as expected (no reason; open issues only,
and never uptime, which closes by itself), snooze until a date (same limits, see
app.services.snooze), reopen, mark fixed ("marked fixed by you" until the next complete run of its
check confirms it or reopens it as came back), assign or unassign (app.services.assignment), one at
a time or in bulk. Bulk re-check starts one re-check per app and check, never an attack-style
check. Every change lands on the issue's timeline; Activity gets one entry per action.

Uses: app.models, app.services (events, scans, github_issues, pages, snooze, assignment),
core.checks. Used by: app.routes.issues.
"""

from collections import defaultdict
from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Finding, FindingEvent, User
from app.schemas.findings import BulkIssueResult, BulkSkip
from app.services import snooze
from app.services.assignment import assign_many
from app.services.events import log_event
from app.services.github_issues import queue_for_changed
from app.services.pages import queue_resolves
from app.services.scans import ScanRefused, create_recheck, recheck_kind
from core.checks import CHECKS

# At most this many re-checks (one per app and check) from one bulk action.
MAX_RECHECKS = 20


class StatusRefused(Exception):
    pass


def set_status(
    db: Session, f: Finding, status: str, reason: str = "", until: date | None = None
) -> str | None:
    """Apply one status change. Returns the timeline event it added, or None when the issue was
    already that way. Raises StatusRefused when ignoring without a reason, or marking as expected
    or snoozing an issue that can't be."""
    now = utcnow()
    kind: str | None = None
    if status == "ignored":
        if not reason.strip():
            raise StatusRefused("say why you ignore it")
        f.status = "ignored"
        f.ignored_reason = reason.strip()[:2000]
        f.manual_fixed = False
        snooze.clear(f)
        kind = "ignored"
    elif status == "expected":
        if f.status == "expected":
            return None
        if f.status != "open":
            raise StatusRefused(
                f"only open issues can be marked as expected; this one is {f.status}"
            )
        if f.source == "uptime":
            # Hidden, it would also silence the next "app is down" alert.
            raise StatusRefused("uptime issues close by themselves")
        f.status = "expected"
        kind = "marked_expected"
    elif status == "snoozed":
        if until is None:
            raise StatusRefused("say until when")
        if why := snooze.refusal(f, until):
            raise StatusRefused(why)
        snooze.apply(f, until, reason)
        kind = "snoozed"
    elif status == "fixed":
        if f.status == "fixed":
            return None
        snooze.clear(f)
        f.status = "fixed"
        f.fixed_at = now
        f.manual_fixed = True
        f.ignored_reason = ""
        kind = "marked_fixed"
    elif f.status == "ignored":
        f.status = "open"
        f.ignored_reason = ""
        kind = "unignored"
    elif f.status in ("expected", "snoozed"):
        f.status = "open"
        snooze.clear(f)
        kind = "reopened"
    elif f.status == "fixed":
        f.status = "open"
        f.fixed_at = None
        f.manual_fixed = False
        kind = "reopened"
    if kind:
        db.add(FindingEvent(finding_id=f.id, kind=kind, at=now))
    return kind


LOG_KIND = {
    "ignored": "issue_ignored",
    "expected": "issue_marked_expected",
    "fixed": "issue_marked_fixed",
    "snoozed": "issue_snoozed",
    "open": "issue_reopened",
}
VERB = {
    "ignored": "ignored",
    "expected": "marked expected",
    "fixed": "marked fixed",
    "snoozed": "snoozed",
    "open": "reopened",
}


def log_change(db: Session, status: str, rows: list[Finding], reason: str = "") -> None:
    """One Activity entry for a status change of one or many issues, by a person."""
    if not rows:
        return
    apps = {f.app_id for f in rows}
    msg = rows[0].title if len(rows) == 1 else f"{len(rows)} issues {VERB[status]}"
    if status == "ignored" and len(rows) > 1:
        msg += f": {reason.strip()[:200]}"
    log_event(
        db,
        LOG_KIND[status],
        msg,
        app_id=apps.pop() if len(apps) == 1 else None,
        actor="user",
        data={"finding_ids": [f.id for f in rows]},
    )
    if status in ("ignored", "expected", "open"):
        queue_for_changed(db, rows)  # their GitHub issues close or reopen now
    if status not in ("open", "snoozed"):
        queue_resolves(db, rows)  # a PagerDuty incident about them may be over (not for a snooze)


def bulk(
    db: Session,
    action: str,
    ids: list[int],
    reason: str = "",
    *,
    by: User | None = None,
    until: date | None = None,
    assignee_id: int | None = None,
) -> BulkIssueResult:
    ids = list(dict.fromkeys(ids))
    found = {f.id: f for f in db.scalars(select(Finding).where(Finding.id.in_(ids)))}
    skipped = [BulkSkip(id=i, reason="no such issue") for i in ids if i not in found]
    rows = [found[i] for i in ids if i in found]
    if action == "recheck":
        return _bulk_recheck(db, rows, skipped)
    if action in ("assign", "unassign"):
        moved = assign_many(db, rows, assignee_id if action == "assign" else None, by)
        skipped += [BulkSkip(id=f.id, reason="already so") for f in rows if f not in moved]
        return BulkIssueResult(action=action, changed=len(moved), skipped=skipped)
    status = {
        "ignore": "ignored",
        "expect": "expected",
        "reopen": "open",
        "fix": "fixed",
        "snooze": "snoozed",
    }[action]
    if status == "ignored" and not reason.strip():
        raise StatusRefused("say why you ignore them")
    changed: list[Finding] = []
    for f in rows:
        try:
            done = set_status(db, f, status, reason, until)
        except StatusRefused as exc:
            skipped.append(BulkSkip(id=f.id, reason=str(exc)))
            continue
        if done:
            changed.append(f)
        else:
            skipped.append(BulkSkip(id=f.id, reason=f"already {f.status}"))
    log_change(db, status, changed, reason)
    return BulkIssueResult(action=action, changed=len(changed), skipped=skipped)


def _bulk_recheck(db: Session, rows: list[Finding], skipped: list[BulkSkip]) -> BulkIssueResult:
    groups: dict[tuple[int, str], list[Finding]] = defaultdict(list)
    for f in rows:
        if f.source == "uptime":
            skipped.append(BulkSkip(id=f.id, reason="uptime closes by itself"))
            continue
        kind = recheck_kind(f)
        if kind in CHECKS and CHECKS[kind].attack:
            # Attack-style checks start one at a time, from the issue or New scan, never in bulk.
            skipped.append(BulkSkip(id=f.id, reason=f"{CHECKS[kind].label} is attack-style"))
            continue
        groups[(f.app_id, kind)].append(f)
    scan_ids: list[int] = []
    changed = 0
    for n, ((_, kind), group) in enumerate(groups.items()):
        if n >= MAX_RECHECKS:
            skipped += [BulkSkip(id=f.id, reason="too many re-checks at once") for f in group]
            continue
        try:
            scan = create_recheck(db, group[0])
        except ScanRefused as exc:
            skipped += [BulkSkip(id=f.id, reason=str(exc)) for f in group]
            continue
        scan.summary = {**(scan.summary or {}), "finding_ids": [f.id for f in group]}
        label = CHECKS[kind].label if kind in CHECKS else kind
        msg = group[0].title if len(group) == 1 else f"{len(group)} issues ({label})"
        log_event(db, "recheck_started", f"Re-check: {msg}", app_id=group[0].app_id, actor="user")
        scan_ids.append(scan.id)
        changed += len(group)
    return BulkIssueResult(action="recheck", changed=changed, skipped=skipped, scan_ids=scan_ids)
