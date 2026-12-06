"""Scans: list (all apps or one, filtered by status, what started it, check and age, with or
without the code scans a commit started), start one,
view one with its jobs' outcome, retry a failed, partly failed or cancelled one (same checks and
options), cancel a queued or running one, delete one (to Trash, app.services.trash). A queued
scan, listed or viewed, also carries its place in the queue and a rough wait
(app.services.queue_eta). Members start, cancel and retry scans like admins; deleting one is admin
only (app.services.roles).

Scans only queue jobs; the worker runs them, and stops a cancelled one's (Agent rule 6).
Uses: app.services.scans, app.services.queue_eta, app.models. Used by: app.main.
"""

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import ColumnElement, and_, exists, or_, select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user, current_user
from app.models import App, Job, Scan, User
from app.routes.apps import get_app
from app.schemas.scans import ScanCreate, ScanDetail, ScanJobOut, ScanOut, ScanRename
from app.services.events import log_event
from app.services.projects import in_project
from app.services.queue_eta import QueueSpot, queue_spots
from app.services.scans import ScanRefused, cancel_scan, create_scan, retry_scan
from app.services.trash import trash_report
from core.checks import CHECKS, code_kinds

router = APIRouter(prefix="/api/scans", tags=["scans"])


def scan_out(
    scan: Scan, names: dict[int, str], spots: dict[int, QueueSpot] | None = None
) -> ScanOut:
    out = ScanOut.model_validate(scan)
    out.app_name = names.get(scan.app_id, "")
    spot = (spots or {}).get(scan.id)
    if spot is not None:
        out.queue_position = spot.position
        out.eta_seconds = spot.eta_seconds
    return out


def _names(db: Session) -> dict[int, str]:
    return {sid: name for sid, name in db.execute(select(App.id, App.name)).all()}


def _status_cond(values: list[str]) -> ColumnElement[bool]:
    """Scan statuses, plus "partial": done, but some checks failed (summary.failed_checks)."""
    conds: list[ColumnElement[bool]] = []
    plain = [v for v in values if v != "partial"]
    if plain:
        conds.append(Scan.status.in_(plain))
    if "partial" in values:
        conds.append(and_(Scan.status == "done", Scan.summary["failed_checks"].is_not(None)))
    return or_(*conds)


def _get_scan(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such scan")
    return scan


@router.get("", response_model=list[ScanOut])
def list_scans(
    app_id: int | None = None,
    project_id: int | None = None,
    status_: list[str] = Query(default=[], alias="status"),
    trigger: list[str] = Query(default=[]),
    check: str | None = Query(default=None, description="Only scans that ran this check kind"),
    within_hours: int | None = Query(
        default=None, ge=1, le=24 * 366, description="Only scans queued in the last N hours"
    ),
    commit_code: bool | None = Query(
        default=None,
        description="Code scans a commit started: false leaves them out, true lists only them",
    ),
    limit: int = Query(default=50, le=500),
    offset: int = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[ScanOut]:
    q = select(Scan).order_by(Scan.id.desc()).limit(limit).offset(offset)
    if commit_code is not None:
        only_code = and_(
            Scan.trigger == "commit",
            ~exists().where(Job.scan_id == Scan.id, Job.kind.not_in(code_kinds())),
        )
        q = q.where(only_code if commit_code else ~only_code)
    if app_id is not None:
        q = q.where(Scan.app_id == app_id)
    if project_id is not None:
        q = q.where(in_project(Scan.app_id, project_id))
    if status_:
        q = q.where(_status_cond(status_))
    if trigger:
        q = q.where(Scan.trigger.in_(trigger))
    if check:
        q = q.where(exists().where(Job.scan_id == Scan.id, Job.kind == check))
    if within_hours is not None:
        q = q.where(Scan.created_at >= utcnow() - timedelta(hours=within_hours))
    names = _names(db)
    rows = list(db.scalars(q))
    spots = queue_spots(db, rows)
    return [scan_out(s, names, spots) for s in rows]


@router.post("", response_model=ScanOut, status_code=201)
def start_scan(
    body: ScanCreate, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ScanOut:
    app = get_app(db, body.app_id)
    # An app's first scan is quiet (no alert flood for what was already wrong).
    first = db.scalar(select(Scan.id).where(Scan.app_id == app.id).limit(1)) is None
    try:
        scan = create_scan(
            db,
            app,
            body.kind,
            trigger="first" if first else "manual",
            kinds=body.kinds,
            options=body.options,
        )
    except ScanRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    log_event(db, "scan_started", f"{scan.kind} scan started", app_id=app.id, actor="user")
    db.commit()
    return scan_out(scan, {app.id: app.name})


@router.get("/{scan_id}", response_model=ScanDetail)
def read_scan(
    scan_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ScanDetail:
    scan = _get_scan(db, scan_id)
    spots = queue_spots(db, [scan])
    out = ScanDetail.model_validate(scan_out(scan, _names(db), spots).model_dump())
    jobs = db.scalars(select(Job).where(Job.scan_id == scan.id).order_by(Job.id))
    out.jobs = [
        ScanJobOut(
            kind=j.kind,
            label=CHECKS[j.kind].label if j.kind in CHECKS else j.kind,
            status=j.status,
            attempts=j.attempts,
            last_error=j.last_error,
            created_at=j.created_at,
            started_at=j.locked_at,
            finished_at=j.finished_at,
        )
        for j in jobs
    ]
    return out


@router.post("/{scan_id}/retry", response_model=ScanOut, status_code=201)
def retry(scan_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)) -> ScanOut:
    """A new scan of the same app with the same checks and options as this failed, partly failed
    or cancelled one. Attack-style checks run again too: the dashboard warns before it asks."""
    old = _get_scan(db, scan_id)
    try:
        scan = retry_scan(db, old, allow_attack=True)
    except ScanRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    log_event(
        db,
        "scan_started",
        f"{scan.kind} scan started (retry of #{old.id})",
        app_id=scan.app_id,
        actor="user",
        data={"scan_id": scan.id, "retry_of": old.id},
    )
    db.commit()
    return scan_out(scan, _names(db))


@router.post("/{scan_id}/cancel", response_model=ScanOut)
def cancel(scan_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)) -> ScanOut:
    """Cancel a queued or running scan: queued checks are dropped, a running one is stopped by the
    worker. The scan shows "cancelling" until then, and "cancelled" after."""
    scan = _get_scan(db, scan_id)
    try:
        cancel_scan(db, scan, actor="user")
    except ScanRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return scan_out(scan, _names(db))


@router.patch("/{scan_id}", response_model=ScanOut)
def rename(
    scan_id: int, body: ScanRename, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ScanOut:
    """Give a report a name, or clear it (empty)."""
    scan = _get_scan(db, scan_id)
    scan.label = body.label.strip() or None
    db.commit()
    return scan_out(scan, _names(db))


@router.delete("/{scan_id}", status_code=204)
def delete(scan_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> None:
    """Move a report to Trash (one still going is cancelled first). The issues it found and their
    history stay; its report link answers not found until it is restored."""
    trash_report(db, _get_scan(db, scan_id))
    db.commit()
