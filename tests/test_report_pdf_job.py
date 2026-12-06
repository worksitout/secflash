"""Tests for the report PDF job in the worker, with the Chromium render replaced by a stand-in:
the job takes the heavy slot (no second heavy job runs beside it, and it waits for a running
one), stores the file for a day and kills its token, writes a failure in plain words without the
token, stops when the PDF is cancelled or runs out of time, and does nothing for a PDF cancelled
while it waited. The token it hands the render works for that report and only during the render.

Uses: worker.main.run_one, worker.jobs.report_pdf, worker.cancel, app.services.report_pdf.
Used by: pytest.
"""

import threading
import time
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import Job, ReportPdf, Scan
from app.services import report_pdf
from tests.helpers import client, setup_admin
from tests.report_scenarios import build
from worker import cancel, queue
from worker.jobs import report_pdf as job_module
from worker.jobs.pdf_render import RenderFailed
from worker.main import run_one

PDF = b"%PDF-1.7 stand-in"
# The heavy kinds these tests queue (closing a scan also queues a light alert delivery).
HEAVY = (report_pdf.KIND, "page_visit", "zap_baseline")


def _queued(db: Session, variant: str = "full") -> tuple[Scan, ReportPdf]:
    setup_admin(client())
    scan = build(db, "full")
    pdf = report_pdf.request_pdf(db, scan, variant, None)
    db.commit()
    return scan, pdf


def _render_with(monkeypatch: pytest.MonkeyPatch, render: Any) -> None:
    monkeypatch.setattr(job_module, "render_pdf", render)


def _run(db: Session) -> bool:
    """Run the PDF job (closing the scan queued an alert delivery; that isn't under test)."""
    return run_one(db, cancel_poll=0.1, kinds=[report_pdf.KIND])


def _reload(db: Session, pdf: ReportPdf) -> ReportPdf:
    again = db.get(ReportPdf, pdf.id, populate_existing=True)
    assert again is not None
    return again


def test_job_stores_the_file_and_kills_the_token(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan, pdf = _queued(db, "customer")
    seen: dict[str, Any] = {}

    def render(token: str, paper: str) -> bytes:
        # What Chromium's page does: trade the token, once, with no login.
        c = client()
        r = c.post("/api/render/report", headers={"X-Render-Token": token})
        seen["status"], seen["body"], seen["paper"] = r.status_code, r.json(), paper
        seen["again"] = c.post("/api/render/report", headers={"X-Render-Token": token}).status_code
        seen["token"] = token
        return PDF

    _render_with(monkeypatch, render)
    assert _run(db) is True
    assert seen["status"] == 200 and seen["again"] == 404
    assert seen["body"]["variant"] == "customer"
    assert seen["body"]["customer"]["report"]["id"] == f"SF-R-{scan.id:04d}"
    assert seen["paper"] == "a4"
    done = _reload(db, pdf)
    assert done.status == "done" and done.data == PDF and done.size == len(PDF)
    assert done.token_hash is None
    assert done.expires_at is not None
    assert abs((done.expires_at - utcnow()) - report_pdf.KEEP).total_seconds() < 60
    job = db.scalar(select(Job).where(Job.kind == report_pdf.KIND))
    assert job is not None and job.status == "done"
    # After the render the token is dead.
    r = client().post("/api/render/report", headers={"X-Render-Token": seen["token"]})
    assert r.status_code == 404


def test_job_is_heavy_one_at_a_time(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _, pdf = _queued(db)
    seen: dict[str, Any] = {}

    def render(token: str, paper: str) -> bytes:
        # While Chromium renders, no other heavy job (ZAP, a page visit) may be claimed.
        with get_sessionmaker()() as other:
            queue.enqueue(other, "page_visit", heavy=True)
            other.commit()
            seen["claimed"] = queue.claim(other, "second-worker", kinds=HEAVY)
        return PDF

    _render_with(monkeypatch, render)
    assert _run(db) is True
    assert seen["claimed"] is None
    assert _reload(db, pdf).status == "done"


def test_job_waits_for_a_running_heavy_job(db: Session) -> None:
    queue.enqueue(db, "zap_baseline", heavy=True)  # older than the PDF's job: claimed first
    db.commit()
    _, pdf = _queued(db)
    first = queue.claim(db, "w1", kinds=HEAVY)
    assert first is not None and first.kind == "zap_baseline"
    assert queue.claim(db, "w2", kinds=HEAVY) is None  # the PDF waits for the heavy slot
    queue.finish(db, first)
    second = queue.claim(db, "w2", kinds=HEAVY)
    assert second is not None and second.kind == report_pdf.KIND
    assert _reload(db, pdf).status == "queued"


def test_a_failed_render_is_written_in_plain_words_without_the_token(
    db: Session, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _, pdf = _queued(db)
    tokens: list[str] = []

    def render(token: str, paper: str) -> bytes:
        tokens.append(token)
        raise RuntimeError(f"page.goto: Timeout navigating to http://web/render/report#{token}")

    _render_with(monkeypatch, render)
    with caplog.at_level("WARNING"):
        assert _run(db) is True
    failed = _reload(db, pdf)
    assert failed.status == "failed" and failed.error == job_module.NO_PAGE
    assert failed.data is None and failed.token_hash is None and failed.expires_at is None
    assert tokens[0] not in caplog.text and "[token]" in caplog.text
    job = db.scalar(select(Job).where(Job.kind == report_pdf.KIND))
    assert job is not None and job.status == "done"  # the failure is on the PDF; no retry


def test_the_pages_own_reason_is_shown(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _, pdf = _queued(db)

    def render(token: str, paper: str) -> bytes:
        raise RenderFailed("The PDF is too large.")

    _render_with(monkeypatch, render)
    _run(db)
    assert _reload(db, pdf).error == "The PDF is too large."


def _slow(started: threading.Event) -> Any:
    def render(token: str, paper: str) -> bytes:
        started.set()
        for _ in range(600):  # stands in for Chromium: ends when the watch stops the job
            time.sleep(0.05)
            cancel.check()
        return PDF

    return render


def test_cancel_stops_a_running_render(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    scan, pdf = _queued(db)
    started = threading.Event()
    _render_with(monkeypatch, _slow(started))

    def stop() -> None:
        assert started.wait(20)
        with get_sessionmaker()() as other:
            row = other.get(ReportPdf, pdf.id)
            assert row is not None
            assert report_pdf.cancel_pdf(other, row).status == "cancelling"
            other.commit()

    t = threading.Thread(target=stop)
    t.start()
    began = time.monotonic()
    assert _run(db) is True
    t.join()
    assert time.monotonic() - began < 20
    ended = _reload(db, pdf)
    assert ended.status == "cancelled" and ended.data is None and ended.token_hash is None
    # The heavy slot is free again.
    queue.enqueue(db, "page_visit", heavy=True)
    db.commit()
    assert queue.claim(db, "w", kinds=HEAVY) is not None
    assert scan.status == "done"  # the report itself is untouched


def test_a_render_that_takes_too_long_is_stopped(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, pdf = _queued(db)
    _render_with(monkeypatch, _slow(threading.Event()))
    job = queue.claim(db, kinds=[report_pdf.KIND])
    assert job is not None
    job_module.run_report_pdf(db, job, poll=0.1, limit=0.3)
    ended = _reload(db, pdf)
    assert ended.status == "failed" and ended.error == job_module.TOO_SLOW


def test_a_pdf_cancelled_while_it_waited_is_never_rendered(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, pdf = _queued(db)
    report_pdf.cancel_pdf(db, pdf)
    db.commit()

    def render(token: str, paper: str) -> bytes:
        raise AssertionError("must not render")

    _render_with(monkeypatch, render)
    assert _run(db) is True
    assert _reload(db, pdf).status == "cancelled"
