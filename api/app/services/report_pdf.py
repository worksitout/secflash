"""A report as a real PDF file: asking for one (a heavy job on the queue, never rendered inside a
request), cancelling it, the one-time render token and what the print page gets for it, and the
finished file's short life.

The worker's Chromium has no login. When its job starts, the worker makes a random token, keeps
only its SHA-256 here and opens the print page with the token. The page trades it once, within
two minutes, for the data of the one report its row names (render_bundle); the token is cleared
when the render ends. A file is kept for a day (KEEP) and replaced when the same version of the
same report is asked for again.

Uses: app.models (ReportPdf, Job, Scan), app.services (reports, report_customer, report_controls,
pdf_branding, report_rows.report_rows), worker.queue (enqueue). Used by: app.routes (report_pdfs,
render), worker.jobs.report_pdf, worker.maintenance.
"""

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, delete, func, select, update
from sqlalchemy.orm import Session

from app.db import INCLUDE_ARCHIVED, utcnow
from app.models import App, Job, ReportPdf, Scan, User
from app.services import pdf_branding
from app.services.report_controls import by_control
from app.services.report_customer import customer_view
from app.services.report_rows import report_rows
from app.services.reports import build_report
from core.confidence import LEVELS
from worker.queue import enqueue

KIND = "report_pdf"
# The evidence pack ("controls") is the report by NIST SP 800-53 control (report_controls).
VARIANTS = ("full", "customer", "controls")
KEEP = timedelta(days=1)
TOKEN_TTL = timedelta(minutes=2)
# Being made, or waiting to be.
OPEN = ("queued", "running", "cancelling")
# PDFs waiting or being made across the install: one renders at a time, the rest queue.
MAX_OPEN = 5
# The full PDF writes out this many findings (the worst first); the rest are listed by title. A
# written-out finding is the heavy part of the page, and Chromium shares a 4 GB server.
MAX_DETAILED = 200
WORKER_GONE = "The worker stopped while making this PDF (out of memory?). Try again."
SEV_ORDER = {"critical": 0, "medium": 1, "info": 2}


class PdfRefused(Exception):
    """The PDF can't be asked for; `status` is the HTTP status to answer with."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def request_pdf(db: Session, scan: Scan, variant: str, user: User | None) -> ReportPdf:
    """Queue a PDF of a finished report. One being made for the same report and version is
    returned as it is; an older finished one is replaced."""
    if variant not in VARIANTS:
        raise PdfRefused(400, "The version is full, customer or controls.")
    if scan.status not in ("done", "failed"):
        raise PdfRefused(409, "The report isn't finished yet.")
    same = (ReportPdf.scan_id == scan.id, ReportPdf.variant == variant)
    for pdf in db.scalars(select(ReportPdf).where(*same, ReportPdf.status.in_(OPEN))):
        if settle(db, pdf).status in OPEN:
            return pdf
    waiting = db.scalar(
        select(func.count()).select_from(ReportPdf).where(ReportPdf.status.in_(OPEN))
    )
    if (waiting or 0) >= MAX_OPEN:
        raise PdfRefused(429, f"{MAX_OPEN} PDFs are already being made. Try again in a minute.")
    db.execute(delete(ReportPdf).where(*same))
    pdf = ReportPdf(
        scan_id=scan.id,
        variant=variant,
        paper=pdf_branding.paper(db),
        requested_by=user.id if user else None,
    )
    db.add(pdf)
    db.flush()
    # No scan_id on the job: the scan is closed and must stay closed. One try: a render that
    # killed the worker must not run again by itself.
    pdf.job_id = enqueue(db, KIND, {"pdf_id": pdf.id}, heavy=True, max_attempts=1).id
    db.flush()
    return pdf


def settle(db: Session, pdf: ReportPdf) -> ReportPdf:
    """A PDF whose job ended without finishing it (the worker died, the job was cleaned up) is
    failed, so it never shows as being made forever."""
    if pdf.status not in OPEN:
        return pdf
    job = db.get(Job, pdf.job_id) if pdf.job_id else None
    if job is None or job.status not in ("queued", "running"):
        _end(pdf, "cancelled" if pdf.status == "cancelling" else "failed")
        if pdf.status == "failed":
            pdf.error = WORKER_GONE
        db.flush()
    return pdf


def cancel_pdf(db: Session, pdf: ReportPdf) -> ReportPdf:
    """Stop a PDF that is waiting or being made. A waiting one ends now (its job then finds
    nothing to do); a running one is marked, and the worker stops Chromium within seconds."""
    settle(db, pdf)
    if pdf.status == "queued":
        _end(pdf, "cancelled")
    elif pdf.status == "running":
        pdf.status = "cancelling"
    db.flush()
    return pdf


def _end(pdf: ReportPdf, status: str) -> None:
    pdf.status = status
    pdf.finished_at = utcnow()
    pdf.token_hash = None


def newest(db: Session, scan_id: int) -> list[ReportPdf]:
    """The report's newest PDF of each version (settled), full first."""
    out: dict[str, ReportPdf] = {}
    rows = db.scalars(
        select(ReportPdf).where(ReportPdf.scan_id == scan_id).order_by(ReportPdf.id.desc())
    )
    for pdf in rows:
        out.setdefault(pdf.variant, settle(db, pdf))
    return [out[v] for v in VARIANTS if v in out]


def downloadable(pdf: ReportPdf, now: datetime | None = None) -> bool:
    return (
        pdf.status == "done" and pdf.expires_at is not None and pdf.expires_at > (now or utcnow())
    )


# --- the render token ---------------------------------------------------------------------------


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def mint_token(db: Session, pdf: ReportPdf, *, now: datetime | None = None) -> str:
    """A fresh token for this PDF's render (the worker calls it as the job starts). Only its hash
    is stored; an earlier token of the row stops working."""
    token = secrets.token_urlsafe(32)
    pdf.token_hash = _hash(token)
    pdf.token_expires_at = (now or utcnow()) + TOKEN_TTL
    pdf.token_used_at = None
    db.flush()
    return token


def redeem_token(db: Session, token: str, *, now: datetime | None = None) -> ReportPdf | None:
    """Trade a render token for its PDF row: once, before it expires, and only while that PDF is
    being made. One UPDATE decides, so two tries at the same moment can't both win."""
    now = now or utcnow()
    pdf_id = db.scalar(
        update(ReportPdf)
        .where(
            ReportPdf.token_hash == _hash(token),
            ReportPdf.token_used_at.is_(None),
            ReportPdf.token_expires_at > now,
            ReportPdf.status == "running",
        )
        .values(token_used_at=now)
        .returning(ReportPdf.id)
    )
    return db.get(ReportPdf, pdf_id) if pdf_id is not None else None


# --- what the print page gets -------------------------------------------------------------------


def detail_cut(report: dict[str, Any], limit: int = MAX_DETAILED) -> dict[str, Any] | None:
    """Which findings a large report's PDF writes out in full: the `limit` worst (by severity,
    then confidence, then points). None when all fit. {"keys": row keys, "listed_only": how many
    are left}."""
    rows = report_rows(report)
    if len(rows) <= limit:
        return None
    rows.sort(
        key=lambda r: (
            SEV_ORDER.get(str(r.get("severity")), 9),
            -LEVELS.get(str(r.get("confidence")), 0),
            -(r.get("points") or 0),
        )
    )
    return {"keys": [r["key"] for r in rows[:limit]], "listed_only": len(rows) - limit}


def render_bundle(db: Session, pdf: ReportPdf) -> dict[str, Any] | None:
    """Everything the print page needs, in one answer (the token works once): the version, the
    branding and that version's data. The customer version never carries the full report."""
    # An archived app's reports still open, so their PDFs are still made. Trash stays hidden.
    db.info[INCLUDE_ARCHIVED] = True
    scan = db.get(Scan, pdf.scan_id)
    app = db.get(App, scan.app_id) if scan else None
    if scan is None or app is None:
        return None
    report = build_report(db, scan, app)
    out: dict[str, Any] = {
        "variant": pdf.variant,
        "branding": pdf_branding.branding(db),
        "generated_at": utcnow().isoformat(),
    }
    if pdf.variant == "customer":
        out["customer"] = customer_view(report)
    elif pdf.variant == "controls":
        out["controls"] = by_control(db, scan, app, report)
    else:
        out["report"] = report
        out["cut"] = detail_cut(report)
    return out


# --- cleanup ------------------------------------------------------------------------------------


def expired(now: datetime) -> Select[Any]:
    """Ids of PDFs past their day, and of ones that ended without a file a day ago (for the
    daily cleanup)."""
    return select(ReportPdf.id).where(
        (ReportPdf.expires_at < now)
        | (ReportPdf.expires_at.is_(None) & (ReportPdf.created_at < now - KEEP))
    )
