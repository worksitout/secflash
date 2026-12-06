"""Reports: GET /api/reports/:scan_id, a scan written up (see app.services.reports): finished, or
live while it is queued or running (from the checks done so far; the dashboard polls it), and GET
/api/reports/:scan_id/export, a finished scan's report as a JSON, CSV or Markdown download
(written by the MCP export). The dashboard prints it to PDF. GET /api/reports/:scan_id/controls
is the report by NIST SP 800-53 control (app.services.report_controls), as JSON or a CSV file.
GET /api/reports/:scan_id/compare/:other_id compares two finished reports of one app
(app.services.report_compare; the older is "before"), and .../export downloads that as JSON or
Markdown. Any logged-in user may read both. A deleted scan's report is a plain 404.

Uses: app.services.reports, app.services.report_compare(_md),
app.mcptools.export, app.services.exports, app.services.report_controls, app.services.app_kind
(file names), app.routes.apps.
Used by: app.main.
"""

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.mcptools.export import Format, export
from app.models import Scan, User
from app.routes.apps import get_app
from app.services.app_kind import file_label
from app.services.exports import file_response
from app.services.report_compare import CompareRefused, compare_reports
from app.services.report_compare_md import CompareFormat, compare_file
from app.services.report_controls import by_control, controls_csv
from app.services.reports import build_report, report_code

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _finished(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.status not in ("done", "failed"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no finished scan with this id")
    return scan


@router.get("/{scan_id}")
def read_report(
    scan_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no scan with this id")
    return build_report(db, scan, get_app(db, scan.app_id))


@router.get(
    "/{scan_id}/export",
    response_class=Response,
    responses={200: {"content": {"application/json": {}, "text/csv": {}, "text/markdown": {}}}},
)
def export_report(
    scan_id: int,
    format: Format = "json",
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> Response:
    """The report as a file: JSON (everything), CSV (one row per open issue) or Markdown."""
    scan = _finished(db, scan_id)
    app = get_app(db, scan.app_id)
    out = export(build_report(db, scan, app), file_label(app), scan.id, format)
    return file_response(str(out["content"]), str(out["filename"]), format)


@router.get(
    "/{scan_id}/controls",
    responses={200: {"content": {"application/json": {}, "text/csv": {}}}},
)
def report_controls(
    scan_id: int,
    format: Literal["json", "csv"] = "json",
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> Any:
    """The finished report by NIST SP 800-53 control: per control the checks that ran, open
    findings, findings fixed in the 30 days before the report and the CWE classes looked for."""
    scan = _finished(db, scan_id)
    app = get_app(db, scan.app_id)
    view = by_control(db, scan, app, build_report(db, scan, app))
    if format == "json":
        return view
    name = f"secflash-{file_label(app)}-{report_code(scan.id)}-controls.csv"
    return file_response(controls_csv(view), name, "csv")


def _compare(db: Session, scan_id: int, other_id: int) -> dict[str, Any]:
    try:
        return compare_reports(db, scan_id, other_id)
    except CompareRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc


@router.get("/{scan_id}/compare/{other_id}")
def compare_report(
    scan_id: int, other_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    """Two finished reports of one app, before vs after: scores per group, issues new, fixed,
    still open and came back, speed per page both measured, and the checks only one of them ran."""
    return _compare(db, scan_id, other_id)


@router.get(
    "/{scan_id}/compare/{other_id}/export",
    response_class=Response,
    responses={200: {"content": {"application/json": {}, "text/markdown": {}}}},
)
def export_compare(
    scan_id: int,
    other_id: int,
    format: CompareFormat = "json",
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> Response:
    """The comparison as a file: JSON (everything) or Markdown."""
    c = _compare(db, scan_id, other_id)
    content, name = compare_file(c, file_label(get_app(db, c["app"]["id"])), format)
    return file_response(content, name, format)
