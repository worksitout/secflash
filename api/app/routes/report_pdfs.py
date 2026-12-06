"""A report as a PDF file, for the report's Export menu. POST /api/reports/:scan_id/pdf queues one
(full, the customer version, or the evidence pack by control) as a heavy job and answers at once;
GET lists the report's newest PDF of each version with its state; DELETE .../pdf/:pdf_id stops
one that is waiting or being made; GET .../pdf/:pdf_id/file downloads a finished one for a day.
Any logged-in user who has passed two-factor may do all four, like reading the report and its
other exports; nobody else can. Nothing is rendered in a request: the worker's Chromium does it
(worker.jobs.report_pdf).

Uses: app.services.report_pdf, app.services.app_kind (file names), app.routes.apps.
Used by: app.main.
"""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import ReportPdf, Scan, User
from app.routes.apps import get_app
from app.services import report_pdf
from app.services.app_kind import file_label
from app.services.reports import report_code

router = APIRouter(prefix="/api/reports", tags=["reports"])

Variant = Literal["full", "customer", "controls"]


class PdfIn(BaseModel):
    variant: Variant


class PdfOut(BaseModel):
    id: int
    variant: Variant
    # queued, running, cancelling, done, failed or cancelled.
    status: str
    # Why it failed, in plain words; empty otherwise.
    error: str
    created_at: datetime
    finished_at: datetime | None
    # Until when the file can be downloaded (a finished one).
    expires_at: datetime | None
    size: int
    # The download link while the file is there; None before and after.
    file: str | None


def _out(pdf: ReportPdf) -> PdfOut:
    ready = report_pdf.downloadable(pdf)
    return PdfOut(
        id=pdf.id,
        variant=pdf.variant,  # type: ignore[arg-type]
        status=pdf.status,
        error=pdf.error,
        created_at=pdf.created_at,
        finished_at=pdf.finished_at,
        expires_at=pdf.expires_at,
        size=pdf.size,
        file=f"/api/reports/{pdf.scan_id}/pdf/{pdf.id}/file" if ready else None,
    )


def _scan(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no report with this id")
    return scan


def _pdf(db: Session, scan_id: int, pdf_id: int) -> ReportPdf:
    pdf = db.get(ReportPdf, pdf_id)
    if pdf is None or pdf.scan_id != scan_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no PDF with this id")
    return pdf


@router.post("/{scan_id}/pdf", response_model=PdfOut, status_code=status.HTTP_202_ACCEPTED)
def make_pdf(
    scan_id: int, body: PdfIn, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> PdfOut:
    """Queue the PDF. Asking again while one is being made returns that one."""
    try:
        pdf = report_pdf.request_pdf(db, _scan(db, scan_id), body.variant, user)
    except report_pdf.PdfRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    db.commit()
    return _out(pdf)


@router.get("/{scan_id}/pdf", response_model=list[PdfOut])
def list_pdfs(
    scan_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[PdfOut]:
    out = [_out(p) for p in report_pdf.newest(db, _scan(db, scan_id).id)]
    db.commit()  # a PDF whose worker died is marked failed as it is read
    return out


@router.delete("/{scan_id}/pdf/{pdf_id}", response_model=PdfOut)
def cancel_pdf(
    scan_id: int, pdf_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> PdfOut:
    pdf = report_pdf.cancel_pdf(db, _pdf(db, scan_id, pdf_id))
    db.commit()
    return _out(pdf)


@router.get(
    "/{scan_id}/pdf/{pdf_id}/file",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}, "description": "The PDF."}},
)
def download_pdf(
    scan_id: int, pdf_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> Response:
    pdf = _pdf(db, scan_id, pdf_id)
    if not report_pdf.downloadable(pdf) or pdf.data is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "this PDF is gone; make it again")
    app = get_app(db, _scan(db, scan_id).app_id)
    # The customer file is named by the site only: a repo-only app's repo stays out of it.
    name = (app.host or "report") if pdf.variant == "customer" else file_label(app)
    name = "".join(ch for ch in name if ch.isalnum() or ch in "-_.") or "report"
    tail = {"customer": "-summary", "controls": "-evidence-pack"}.get(pdf.variant, "")
    return Response(
        content=pdf.data,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="secflash-{name}-{report_code(scan_id)}{tail}.pdf"'
            ),
            "Cache-Control": "no-store",
        },
    )
