"""Issues (findings): list with filters, search, sort and counts per severity, the same list as a
CSV or JSON download (GET /api/issues/export), one issue with its timeline, ignore, mark as
expected, reopen or mark fixed, "I fixed it → Re-check" (re-runs only that check), and the same
actions on many issues at once (POST /api/issues/bulk). Lists show open issues unless status says
otherwise, so issues marked expected stay out. The search box also finds issues by their SecFlash
code (SF-SEC-104), and owasp=A05 keeps the issues whose code is in that OWASP Top 10 category.

Filters also pick who works an issue (assignee=me, none or a user id) and how sure an issue is
(confidence=weak, any of proven, strong, plausible, weak), and id=... keeps only the issues named
(the issues behind a line or box on the Visuals page, at most 200). Snoozed issues are hidden
like ignored ones until status asks for them. The default order is most severe first and, within
one severity, most confident first; the same order runs under the "app" sort.

Each issue carries its GitHub issue's number and link, or its Linear or Jira key and link, when
the issues sync opened one.
"This change is ours" (POST /api/issues/{id}/accept-change) is for issues of the site content
watch: the page as it is now becomes its baseline (app.services.site_watch).
Opening one issue here counts as a person having looked at the alerts about it
(app.services.alert_confirm), so they aren't sent again.
Uses: app.models, app.services (scans, issue_status, events, projects, exports, github_issues,
owasp_filter, assignment, issue_notes, confidence, site_watch, alert_confirm), core.codes.
Used by: app.main.
"""

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import ColumnElement, and_, case, false, func, or_, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import current_user
from app.models import App, Finding, User
from app.schemas.findings import (
    BulkIssueAction,
    BulkIssueResult,
    FindingDetail,
    FindingOut,
    FindingPage,
    FindingStatusUpdate,
    GithubIssueLink,
    TrackerIssueLink,
)
from app.schemas.scans import ScanOut
from app.services import alert_confirm, site_watch
from app.services.assignment import AssignRefused
from app.services.assignment import names as people_names
from app.services.confidence import CONFIDENCE_ORDER, parse_levels
from app.services.events import log_event
from app.services.exports import EXPORT_MAX, FILE_RESPONSES, ISSUE_COLUMNS, ListFormat, list_file
from app.services.github_issues import links as github_links
from app.services.github_issues import tracker_links
from app.services.issue_notes import timeline
from app.services.issue_status import StatusRefused, bulk, log_change, set_status
from app.services.owasp_filter import owasp_cond, parse_owasp
from app.services.projects import in_project
from app.services.scans import ScanRefused, create_recheck
from core.codes import resolve
from core.secret_places import file_lines

router = APIRouter(prefix="/api/issues", tags=["issues"])

_SEV_ORDER = case(
    (Finding.severity == "critical", 0),
    (Finding.severity == "medium", 1),
    (Finding.severity == "info", 2),
    else_=3,
)

CODE_RE = re.compile(r"^SF-[A-Z]{3}-\d{3}$", re.IGNORECASE)

Sort = Literal["worst", "newest", "oldest", "app"]
_ORDER = {
    "worst": (_SEV_ORDER, CONFIDENCE_ORDER, Finding.last_seen.desc(), Finding.id.desc()),
    "newest": (Finding.first_seen.desc(), Finding.id.desc()),
    "oldest": (Finding.first_seen.asc(), Finding.id.asc()),
    "app": (
        App.name.asc(),
        _SEV_ORDER,
        CONFIDENCE_ORDER,
        Finding.last_seen.desc(),
        Finding.id.desc(),
    ),
}


def _out(
    f: Finding,
    names: dict[int, str],
    gh: dict[int, dict[str, Any]],
    tracked: dict[int, dict[str, Any]],
    people: dict[int, str],
) -> FindingOut:
    out = FindingOut.model_validate(f)
    out.app_name = names.get(f.app_id, "")
    out.assignee_name = people.get(f.assignee_id or 0, "")
    if f.id in gh:
        out.github_issue = GithubIssueLink(**gh[f.id])
    if f.id in tracked:
        out.tracker_issue = TrackerIssueLink(**tracked[f.id])
    return out


def _get(db: Session, finding_id: int) -> Finding:
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such issue")
    return f


def code_cond(db: Session, code: str) -> ColumnElement[bool]:
    """Issues whose SecFlash code is `code`. Codes are worked out from check_id (core.codes), so
    this resolves the check_ids that exist instead of guessing from the code's patterns."""
    pairs = db.execute(select(Finding.check_id, Finding.category).distinct()).all()
    hits = [
        and_(Finding.check_id == cid, Finding.category == cat)
        for cid, cat in pairs
        if (c := resolve(cid, cat)) is not None and c.code == code.upper()
    ]
    return or_(*hits) if hits else false()


@dataclass
class IssueQuery:
    """The Issues list's filters (all but severity, whose counts the page shows), as SQL."""

    cond: list[ColumnElement[bool]]
    severity: list[str]
    sort: Sort


MAX_IDS = 200


def issue_query(
    app_id: int | None = None,
    project_id: int | None = None,
    severity: list[str] = Query(default=[]),
    category: list[str] = Query(default=[]),
    source: list[str] = Query(default=[], description="The checks that found them"),
    check: list[str] = Query(default=[], description="check_id prefixes, like domain."),
    owasp: list[str] = Query(
        default=[], description="OWASP Top 10:2025 category ids, like A05 (any of them)"
    ),
    status_: list[str] = Query(default=["open"], alias="status"),
    assignee: str = Query(default="", description="me, none (nobody) or a user id"),
    confidence: list[str] = Query(
        default=[], description="How sure: proven, strong, plausible, weak (any of them)"
    ),
    q: str = "",
    id_: list[int] = Query(default=[], alias="id", description="Only these issues (at most 200)"),
    within_hours: int | None = Query(
        default=None, ge=1, le=24 * 366, description="Only issues first found in the last N hours"
    ),
    sort: Sort = "worst",
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> IssueQuery:
    cond: list[ColumnElement[bool]] = []
    if app_id is not None:
        cond.append(Finding.app_id == app_id)
    if len(id_) > MAX_IDS:
        raise HTTPException(422, f"at most {MAX_IDS} ids")
    if id_:
        cond.append(Finding.id.in_(id_))
    if project_id is not None:
        cond.append(in_project(Finding.app_id, project_id))
    if category:
        cond.append(Finding.category.in_(category))
    if source:
        cond.append(Finding.source.in_(source))
    if check:
        cond.append(or_(*(Finding.check_id.startswith(p, autoescape=True) for p in check)))
    try:
        owasp_ids = parse_owasp(owasp)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if owasp_ids:
        cond.append(owasp_cond(db, owasp_ids))
    try:
        levels = parse_levels(confidence)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if levels:
        cond.append(Finding.confidence.in_(levels))
    if status_:
        cond.append(Finding.status.in_(status_))
    if assignee == "none":
        cond.append(Finding.assignee_id.is_(None))
    elif assignee:
        who = user.id if assignee == "me" else int(assignee) if assignee.isdigit() else None
        if who is None:
            raise HTTPException(422, "assignee is me, none or a user id")
        cond.append(Finding.assignee_id == who)
    if within_hours is not None:
        cond.append(Finding.first_seen >= utcnow() - timedelta(hours=within_hours))
    if q.strip():
        like = f"%{q.strip()}%"
        text_match = or_(Finding.title.ilike(like), Finding.location.ilike(like))
        if CODE_RE.match(q.strip()):
            text_match = or_(text_match, code_cond(db, q.strip()))
        cond.append(text_match)
    return IssueQuery(cond=cond, severity=severity, sort=sort)


def _rows(db: Session, f: IssueQuery, limit: int, offset: int = 0) -> list[FindingOut]:
    cond = [*f.cond, Finding.severity.in_(f.severity)] if f.severity else f.cond
    rows = db.scalars(
        select(Finding)
        .join(App, App.id == Finding.app_id)
        .where(*cond)
        .order_by(*_ORDER[f.sort])
        .limit(limit)
        .offset(offset)
    )
    names = {sid: n for sid, n in db.execute(select(App.id, App.name)).all()}
    found = list(rows)
    gh, tracked = github_links(db, found), tracker_links(db, found)
    people = people_names(db)
    return [_out(row, names, gh, tracked, people) for row in found]


@router.get("", response_model=FindingPage)
def list_issues(
    f: IssueQuery = Depends(issue_query),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> FindingPage:
    by_severity = {
        sev: n
        for sev, n in db.execute(
            select(Finding.severity, func.count()).where(*f.cond).group_by(Finding.severity)
        ).all()
    }
    cond = [*f.cond, Finding.severity.in_(f.severity)] if f.severity else f.cond
    total = db.scalar(select(func.count()).select_from(Finding).where(*cond)) or 0
    return FindingPage(items=_rows(db, f, limit, offset), total=total, by_severity=by_severity)


@router.get("/export", response_class=Response, responses=FILE_RESPONSES)
def export_issues(
    format: ListFormat = "csv",
    f: IssueQuery = Depends(issue_query),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> Response:
    """The Issues list with the same filters and sort, as a CSV or JSON file (at most 10,000)."""
    rows = [r.model_dump(mode="json") for r in _rows(db, f, EXPORT_MAX)]
    for row in rows:
        # A code finding's places as "file:line": a grouped pattern finding keeps them in lines.
        if row.get("category") == "code":
            row["lines"] = " ".join(file_lines(row.get("evidence")))
    return list_file(rows, ISSUE_COLUMNS, format, "issues")


@router.post("/bulk", response_model=BulkIssueResult)
def bulk_issues(
    body: BulkIssueAction, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> BulkIssueResult:
    """Re-check, ignore (one reason for all), mark as expected, snooze (until one day), reopen,
    mark fixed, assign to one person or unassign up to 500 issues. Issues that can't take the
    action are listed under skipped with why; re-checks start one per app and check, at most 20,
    never attack-style ones."""
    if body.action == "snooze" and body.until is None:
        raise HTTPException(422, "say until when")
    if body.action == "assign" and body.assignee_id is None:
        raise HTTPException(422, "pick a person")
    try:
        out = bulk(
            db,
            body.action,
            body.ids,
            body.reason,
            by=user,
            until=body.until,
            assignee_id=body.assignee_id,
        )
    except (StatusRefused, AssignRefused) as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return out


@router.get("/{finding_id}", response_model=FindingDetail)
def read_issue(
    finding_id: int, db: Session = Depends(get_db), me: User = Depends(current_user)
) -> FindingDetail:
    f = _get(db, finding_id)
    if alert_confirm.issue_opened(db, f, me.id):
        db.commit()  # the alerts about it count as looked at: they aren't sent again
    app = db.get(App, f.app_id)
    out = FindingDetail.model_validate(f)
    out.app_name = app.name if app else ""
    out.assignee_name = people_names(db).get(f.assignee_id or 0, "")
    if link := github_links(db, [f]).get(f.id):
        out.github_issue = GithubIssueLink(**link)
    if tracked := tracker_links(db, [f]).get(f.id):
        out.tracker_issue = TrackerIssueLink(**tracked)
    out.timeline = timeline(db, f)
    return out


@router.patch("/{finding_id}", response_model=FindingOut)
def set_issue_status(
    finding_id: int,
    body: FindingStatusUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> FindingOut:
    f = _get(db, finding_id)
    try:
        changed = set_status(db, f, body.status, body.reason, body.until)
    except StatusRefused as exc:
        raise HTTPException(422, str(exc)) from exc
    if changed:
        log_change(db, body.status, [f], body.reason)
    db.commit()
    app = db.get(App, f.app_id)
    return _out(
        f,
        {f.app_id: app.name if app else ""},
        github_links(db, [f]),
        tracker_links(db, [f]),
        people_names(db),
    )


@router.post("/{finding_id}/accept-change", response_model=FindingOut)
def accept_change(
    finding_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> FindingOut:
    """ "This change is ours" on an issue of the site content watch: what the last look saw
    becomes the page's baseline, and the issue (with the others on that page) closes."""
    f = _get(db, finding_id)
    try:
        closed = site_watch.accept(db, f)
    except site_watch.AcceptRefused as exc:
        raise HTTPException(422, str(exc)) from exc
    log_change(db, "fixed", closed)
    db.commit()
    app = db.get(App, f.app_id)
    return _out(
        f,
        {f.app_id: app.name if app else ""},
        github_links(db, [f]),
        tracker_links(db, [f]),
        people_names(db),
    )


@router.post("/{finding_id}/recheck", response_model=ScanOut, status_code=201)
def recheck_issue(
    finding_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ScanOut:
    f = _get(db, finding_id)
    try:
        scan = create_recheck(db, f)
    except ScanRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    log_event(db, "recheck_started", f"Re-check: {f.title}", app_id=f.app_id, actor="user")
    db.commit()
    out = ScanOut.model_validate(scan)
    return out
