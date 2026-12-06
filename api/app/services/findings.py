"""Stores a checker's results as findings: new, still open, fixed, or came back.

A check reports every problem it sees for an app. Open findings from the same source
that weren't reported again are marked fixed, unless another check of the same scan saw them.
Fixed ones seen again "came back" (also ones a person marked fixed); open ones reported at a
higher severity "got worse" (a snoozed one that got worse wakes up and counts as such), unless
the result says the rise is quiet (core.findings.QUIET_RISE: only how SecFlash rates changed).
One a person marked fixed that the check no longer sees is confirmed. One whose file left the
scan scope moves to Ignored with OUT_OF_SCOPE as its reason, and opens again if it is reported.
Every save also sets the finding's confidence from its new evidence (app.services.confidence).
Uses: app.models, core.findings, app.services (events, alerts, pages, confidence).
Used by: worker jobs, the Gatus webhook.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, FindingEvent, Scan
from app.services import snooze
from app.services.alerts import alerts_from_outcome
from app.services.confidence import set_confidence
from app.services.events import log_event
from app.services.pages import queue_resolves
from core.findings import QUIET_RISE, SEVERITY_RANK, FindingIn, FindingStatus, Severity
from core.host_block import is_challenge_path

# The reason on a finding the scan itself set aside: its file is no longer in the scan scope.
OUT_OF_SCOPE = "Its file is outside the scan scope"


@dataclass
class RecordOutcome:
    new: list[Finding] = field(default_factory=list)
    came_back: list[Finding] = field(default_factory=list)
    fixed: list[Finding] = field(default_factory=list)
    still_open: list[Finding] = field(default_factory=list)
    worsened: list[Finding] = field(default_factory=list)  # still open, now more severe


def record_results(
    db: Session,
    app: App,
    source: str,
    results: list[FindingIn],
    *,
    scan: Scan | None = None,
    scope_prefix: str | None = None,
    unchecked_pages: Iterable[str] = (),
    unchecked_checks: Iterable[str] = (),
    keep_open: Callable[[Finding], bool] | None = None,
    out_of_scope: Callable[[Finding], bool] | None = None,
    silent: Callable[[Finding], bool] | None = None,
) -> RecordOutcome:
    """Upsert findings for one source. Only call when the check ran to completion.

    scope_prefix limits auto-fixing to findings whose location starts with it, for checks
    that only looked at part of an app. Open findings on unchecked_pages (pages that failed
    to load) or whose check_id starts with one of unchecked_checks (a scanner that didn't
    run) stay open: not seeing them proves nothing. So do open findings keep_open returns True
    for (a lighter run of a check that can't see what a heavier run found), and findings another
    check of the same scan already saw (two checks share a source, like ZAP baseline and full: the
    later one not seeing an issue doesn't undo the earlier one seeing it minutes before).
    Open findings out_of_scope returns True for (their file was taken out of the scan scope) move
    to Ignored with OUT_OF_SCOPE as the reason: not fixed, and no longer on the open list.
    Findings silent returns True for are recorded as usual but raise no alert (an app's own
    "alert me" switch, like the DMARC reports' unknown senders).
    """
    skip_pages = list(unchecked_pages)
    skip_checks = tuple(unchecked_checks)
    now = utcnow()
    out = RecordOutcome()
    seen: set[str] = set()
    for item in results:
        if item.severity == Severity.ok:
            continue
        quiet = item.evidence.get(QUIET_RISE) is True
        if QUIET_RISE in item.evidence:
            evidence = {k: v for k, v in item.evidence.items() if k != QUIET_RISE}
            item = item.model_copy(update={"evidence": evidence})
        fp = item.fingerprint(app.id)
        if fp in seen:
            continue
        seen.add(fp)
        f = db.scalar(select(Finding).where(Finding.fingerprint == fp))
        if f is None:
            f = Finding(
                app_id=app.id,
                fingerprint=fp,
                source=source,
                first_seen=now,
                status=FindingStatus.open,
            )
            db.add(f)
            _apply(f, item, scan, now)
            db.flush()
            db.add(FindingEvent(finding_id=f.id, kind="first_seen", at=now))
            out.new.append(f)
            continue
        was = f.severity
        _apply(f, item, scan, now)
        if f.status == FindingStatus.fixed:
            # Fixed by a scan, or marked fixed by a person: seen again either way.
            f.status = FindingStatus.open
            f.fixed_at = None
            f.manual_fixed = False
            db.add(FindingEvent(finding_id=f.id, kind="came_back", at=now))
            out.came_back.append(f)
        elif f.status == FindingStatus.ignored and f.ignored_reason == OUT_OF_SCOPE:
            # Set aside by a scan when its file left the scope; the file is back in scope.
            f.status = FindingStatus.open
            f.ignored_reason = ""
            db.add(FindingEvent(finding_id=f.id, kind="unignored", at=now))
            out.still_open.append(f)
        elif f.status in (FindingStatus.open, FindingStatus.snoozed):
            worse = not quiet and (
                SEVERITY_RANK.get(item.severity, 0) > SEVERITY_RANK.get(Severity(was), 0)
            )
            if f.status == FindingStatus.snoozed:
                if not worse:
                    continue  # still asleep
                snooze.wake(db, f, now)  # it got worse: open again at once
            out.still_open.append(f)
            if worse:
                out.worsened.append(f)
        # Ignored, expected and snoozed findings stay that way but keep their evidence fresh.

    def looked_and_gone(f: Finding) -> bool:
        """Whether this run looked where f was and didn't see it."""
        if f.fingerprint in seen:
            return False
        if scan is not None and f.scan_id == scan.id:
            return False  # seen earlier in this same scan by another of its checks
        if is_challenge_path(f.location):
            return True  # the firewall's own file, found while it blocked a visit: never the app's
        if scope_prefix is not None and not f.location.startswith(scope_prefix):
            return False
        if skip_checks and f.check_id.startswith(skip_checks):
            return False
        if any(f.location == p or f.location.startswith(p + "#") for p in skip_pages):
            return False
        return not (keep_open is not None and keep_open(f))

    q = select(Finding).where(
        Finding.app_id == app.id, Finding.source == source, Finding.status == FindingStatus.open
    )
    for f in db.scalars(q):
        if f.fingerprint not in seen and out_of_scope is not None and out_of_scope(f):
            f.status = FindingStatus.ignored
            f.ignored_reason = OUT_OF_SCOPE
            db.add(FindingEvent(finding_id=f.id, kind="ignored", at=now))
            continue
        if not looked_and_gone(f):
            continue
        f.status = FindingStatus.fixed
        f.fixed_at = now
        db.add(FindingEvent(finding_id=f.id, kind="fixed", at=now))
        out.fixed.append(f)
    # Marked fixed by a person and now not seen by the check: the scan confirms it.
    q = select(Finding).where(
        Finding.app_id == app.id, Finding.source == source, Finding.manual_fixed.is_(True)
    )
    for f in db.scalars(q):
        if f.status == FindingStatus.fixed and looked_and_gone(f):
            f.manual_fixed = False
            db.add(FindingEvent(finding_id=f.id, kind="fixed", at=now))

    db.flush()
    told = out
    if silent is not None:
        told = RecordOutcome(
            new=[f for f in out.new if not silent(f)],
            came_back=[f for f in out.came_back if not silent(f)],
            worsened=[f for f in out.worsened if not silent(f)],
            fixed=out.fixed,
        )
    alerts_from_outcome(db, app, told, scan)
    queue_resolves(db, out.fixed)
    for f in out.new:
        log_event(db, "new_issue", f"{f.title}", app_id=app.id, data={"finding_id": f.id})
    for f in out.came_back:
        log_event(db, "issue_came_back", f.title, app_id=app.id, data={"finding_id": f.id})
    for f in out.fixed:
        log_event(db, "issue_fixed", f.title, app_id=app.id, data={"finding_id": f.id})
    db.flush()
    return out


def _apply(f: Finding, item: FindingIn, scan: Scan | None, now: datetime) -> None:
    f.check_id = item.check_id
    f.category = item.category.value
    f.severity = item.severity.value
    f.title = item.title
    f.location = item.location
    f.summary = item.summary
    f.evidence = item.evidence
    f.fix = item.fix
    f.last_seen = now
    if scan is not None:
        f.scan_id = scan.id
    set_confidence(f)
