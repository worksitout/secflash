"""The report PDF job (kind report_pdf, heavy: it starts Chromium, so it takes the one heavy
slot). Marks the PDF running, makes its one-time render token, renders the print page
(worker.jobs.pdf_render) and stores the file for a day. While it renders, a watch stops Chromium
when the PDF is cancelled or the render passes its time limit. Every ending is written to the row
in plain words; the token is cleared whatever happened and never reaches a log or an error.

Uses: app.models.ReportPdf, app.services.report_pdf, worker.cancel, worker.jobs.pdf_render.
Used by: worker.main.
"""

import logging
import time
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import Job, ReportPdf
from app.services.report_pdf import KEEP, KIND, mint_token
from core.own_origin import OriginInvalid
from worker.cancel import POLL_SECONDS, CancelWatch, JobCancelled
from worker.jobs.pdf_render import RenderFailed, render_pdf

log = logging.getLogger("secflash.worker")

RENDER_LIMIT_SECONDS = 300.0
TOO_SLOW = "Making the PDF took more than 5 minutes and was stopped. Try again."
NO_PAGE = (
    "The worker couldn't open the report's print page. Check that SecFlash's web service is up."
)
BAD_ADDRESS = "The address the worker loads SecFlash from (WEB_INTERNAL_URL) is wrong"


class PdfWatch(CancelWatch):
    """Stops the render when the PDF is cancelled (or its report deleted) or runs out of time."""

    what = "report PDF"

    def __init__(
        self,
        make_session: Callable[[], Session],
        pdf_id: int,
        *,
        poll: float = POLL_SECONDS,
        limit: float = RENDER_LIMIT_SECONDS,
    ) -> None:
        super().__init__(make_session, pdf_id, KIND, poll=poll)
        self.deadline = time.monotonic() + limit
        self.timed_out = False

    def _asked(self) -> bool:
        if time.monotonic() > self.deadline:
            self.timed_out = True
            return True
        with self.make_session() as db:
            status = db.scalar(select(ReportPdf.status).where(ReportPdf.id == self.scan_id))
        return status != "running"


def _plain(exc: Exception, token: str) -> str:
    """Why the render failed, for the person who asked. The token is never part of it."""
    if isinstance(exc, RenderFailed):
        return str(exc)
    if isinstance(exc, OriginInvalid):
        return f"{BAD_ADDRESS}: {exc}"
    log.warning(
        "report PDF render failed: %s: %s",
        type(exc).__name__,
        str(exc).replace(token, "[token]")[:500],
    )
    return NO_PAGE


def run_report_pdf(
    db: Session,
    job: Job,
    *,
    poll: float = POLL_SECONDS,
    limit: float = RENDER_LIMIT_SECONDS,
) -> None:
    pdf = db.get(ReportPdf, job.payload.get("pdf_id"), with_for_update=True)
    if pdf is None or pdf.status != "queued":
        db.commit()  # cancelled while it waited, or its report was deleted
        return
    pdf.status = "running"
    token = mint_token(db, pdf)
    pdf_id, paper = pdf.id, pdf.paper
    db.commit()

    data, error = b"", ""
    watch = PdfWatch(get_sessionmaker(), pdf_id, poll=poll, limit=limit)
    try:
        with watch:
            data = render_pdf(token, paper)
    except JobCancelled:
        pass
    except Exception as exc:  # noqa: BLE001 (every failure is written to the row)
        error = _plain(exc, token)

    pdf = db.get(ReportPdf, pdf_id, populate_existing=True, with_for_update=True)
    if pdf is None:
        db.commit()
        return
    now = utcnow()
    pdf.token_hash = None
    pdf.finished_at = now
    if watch.timed_out:
        pdf.status, pdf.error = "failed", TOO_SLOW
    elif watch.cancelled.is_set() or pdf.status == "cancelling":
        pdf.status = "cancelled"
    elif error or not data:
        pdf.status, pdf.error = "failed", error or NO_PAGE
    else:
        pdf.status, pdf.data, pdf.size = "done", data, len(data)
        pdf.expires_at = now + KEEP
    db.commit()
