"""Tests for a report's PDF file from the API's side: asking for one queues a heavy job (never a
render in the request), asking twice returns the one being made, the render token works once,
expires, works only while its PDF is being made and opens only its own report, the customer
bundle never carries the full report, a dead worker's PDF shows as failed, cancel, the download
(logged-in users only, for a day, the right report only) and the daily cleanup.

Uses: app.services.report_pdf, the API client, tests.report_scenarios. Used by: pytest.
"""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, ReportPdf, Scan
from app.services import report_pdf
from tests.helpers import client, setup_admin
from tests.report_scenarios import build

RENDER = "/api/render/report"


def _ready(db: Session) -> tuple[TestClient, Scan]:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    db.commit()
    return c, scan


def _other(db: Session, scan: Scan) -> Scan:
    """Another finished report of the same app."""
    now = utcnow()
    other = Scan(app_id=scan.app_id, kind="custom", status="done", started_at=now, finished_at=now)
    db.add(other)
    db.commit()
    return other


def _ask(c: TestClient, scan: Scan, variant: str = "full") -> int:
    r = c.post(f"/api/reports/{scan.id}/pdf", json={"variant": variant})
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "queued"
    return int(r.json()["id"])


def _start(db: Session, pdf_id: int) -> str:
    """What the worker does as the job starts: running, with a fresh token."""
    pdf = db.get(ReportPdf, pdf_id, populate_existing=True)
    assert pdf is not None
    pdf.status = "running"
    token = report_pdf.mint_token(db, pdf)
    db.commit()
    return token


def _finish(db: Session, pdf_id: int, data: bytes = b"%PDF-1.7 test") -> None:
    pdf = db.get(ReportPdf, pdf_id, populate_existing=True)
    assert pdf is not None
    pdf.status, pdf.data, pdf.size = "done", data, len(data)
    pdf.finished_at = utcnow()
    pdf.expires_at = utcnow() + report_pdf.KEEP
    db.commit()


def _redeem(token: str) -> TestClient:
    """A client with no login at all, like the worker's Chromium."""
    c = client()
    c.headers["X-Render-Token"] = token
    return c


def test_asking_queues_one_heavy_job_and_never_renders(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    jobs = list(db.scalars(select(Job).where(Job.kind == report_pdf.KIND)))
    assert len(jobs) == 1
    job = jobs[0]
    assert job.heavy and job.max_attempts == 1 and job.scan_id is None
    assert job.payload == {"pdf_id": pdf_id}
    # Asking again while it waits returns the same one; the other version is its own file.
    assert _ask(c, scan) == pdf_id
    assert _ask(c, scan, "customer") != pdf_id
    listed = c.get(f"/api/reports/{scan.id}/pdf").json()
    assert [p["variant"] for p in listed] == ["full", "customer"]
    assert all(p["file"] is None for p in listed)


def test_refused_for_a_bad_version_a_live_report_and_a_full_queue(db: Session) -> None:
    c, scan = _ready(db)
    assert c.post(f"/api/reports/{scan.id}/pdf", json={"variant": "secret"}).status_code == 422
    assert c.post("/api/reports/9999/pdf", json={"variant": "full"}).status_code == 404
    live = Scan(app_id=scan.app_id, kind="full", status="running")
    db.add(live)
    db.commit()
    assert c.post(f"/api/reports/{live.id}/pdf", json={"variant": "full"}).status_code == 409
    for _ in range(report_pdf.MAX_OPEN):
        _ask(c, _other(db, scan))
    r = c.post(f"/api/reports/{scan.id}/pdf", json={"variant": "full"})
    assert r.status_code == 429


def test_render_token_works_once(db: Session) -> None:
    c, scan = _ready(db)
    token = _start(db, _ask(c, scan))
    first = _redeem(token).post(RENDER)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["variant"] == "full"
    assert body["report"]["scan"]["id"] == scan.id
    assert "customer" not in body
    assert _redeem(token).post(RENDER).status_code == 404


def test_render_token_expires(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    token = _start(db, pdf_id)
    pdf = db.get(ReportPdf, pdf_id)
    assert pdf is not None and pdf.token_expires_at is not None
    assert pdf.token_expires_at - utcnow() <= report_pdf.TOKEN_TTL
    late = utcnow() + report_pdf.TOKEN_TTL + timedelta(seconds=1)
    assert report_pdf.redeem_token(db, token, now=late) is None
    pdf.token_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert _redeem(token).post(RENDER).status_code == 404


def test_render_token_opens_only_its_own_report(db: Session) -> None:
    c, scan = _ready(db)
    other = _other(db, scan)
    token = _start(db, _ask(c, scan, "customer"))
    other_token = _start(db, _ask(c, other))
    # The caller can't name a report: a report id in the address or the body changes nothing.
    r = _redeem(token).post(f"{RENDER}?scan_id={other.id}", json={"scan_id": other.id})
    assert r.status_code == 200
    body = r.json()
    assert body["variant"] == "customer"
    assert body["customer"]["report"]["id"] == f"SF-R-{scan.id:04d}"
    # The customer version never carries the full report.
    assert "report" not in body and "cut" not in body
    mine = _redeem(other_token).post(RENDER).json()
    assert mine["report"]["scan"]["id"] == other.id


def test_render_refuses_everything_that_is_not_a_live_token(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    assert client().post(RENDER).status_code == 404  # no token
    assert _redeem("not-a-token").post(RENDER).status_code == 404
    assert _redeem("x" * 500).post(RENDER).status_code == 422  # longer than any token
    # A logged-in session is no substitute for the token.
    assert c.post(RENDER).status_code == 404
    # Only the hash is stored.
    token = _start(db, pdf_id)
    pdf = db.get(ReportPdf, pdf_id)
    assert pdf is not None and pdf.token_hash and token not in pdf.token_hash
    assert len(pdf.token_hash) == 64
    # A token minted again replaces the earlier one.
    again = report_pdf.mint_token(db, pdf)
    db.commit()
    assert _redeem(token).post(RENDER).status_code == 404
    # The render ended (done, failed or cancelled): its token is dead even if never used.
    pdf.status = "cancelled"
    db.commit()
    assert _redeem(again).post(RENDER).status_code == 404


def test_a_deleted_report_gives_nothing(db: Session) -> None:
    c, scan = _ready(db)
    token = _start(db, _ask(c, scan))
    db.delete(db.get(Scan, scan.id))
    db.commit()
    assert _redeem(token).post(RENDER).status_code == 404


def test_download_needs_a_logged_in_user_who_may_read_the_report(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    url = f"/api/reports/{scan.id}/pdf/{pdf_id}/file"
    assert c.get(url).status_code == 404  # not made yet
    _finish(db, pdf_id)
    ok = c.get(url)
    assert ok.status_code == 200
    assert ok.content == b"%PDF-1.7 test"
    assert ok.headers["content-type"] == "application/pdf"
    assert ok.headers["cache-control"] == "no-store"
    assert f"SF-R-{scan.id:04d}.pdf" in ok.headers["content-disposition"]
    assert c.get(f"/api/reports/{scan.id}/pdf").json()[0]["file"] == url
    # Nobody without a session: not the file, not the list, not a new PDF, not a cancel.
    anon = client()
    assert anon.get(url).status_code == 401
    assert anon.get(f"/api/reports/{scan.id}/pdf").status_code == 401
    assert anon.post(f"/api/reports/{scan.id}/pdf", json={"variant": "full"}).status_code == 401
    assert anon.delete(f"/api/reports/{scan.id}/pdf/{pdf_id}").status_code == 401
    # A password without the two-factor code isn't a login yet.
    half = client()
    r = half.post(
        "/api/auth/login", json={"email": "admin@example.com", "password": "correct horse battery"}
    )
    assert r.status_code == 200, r.text
    assert half.get(url).status_code == 401
    # A render token is not a download ticket either.
    assert _redeem("anything").get(url).status_code == 401
    # The file belongs to its report: another report's address doesn't serve it.
    other = _other(db, scan)
    assert c.get(f"/api/reports/{other.id}/pdf/{pdf_id}/file").status_code == 404


def test_the_file_is_gone_after_a_day_and_the_cleanup_removes_it(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    _finish(db, pdf_id)
    pdf = db.get(ReportPdf, pdf_id)
    assert pdf is not None
    pdf.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert c.get(f"/api/reports/{scan.id}/pdf/{pdf_id}/file").status_code == 404
    assert c.get(f"/api/reports/{scan.id}/pdf").json()[0]["file"] is None
    assert list(db.scalars(report_pdf.expired(utcnow()))) == [pdf_id]
    # A fresh one is kept; one that failed a day ago goes too.
    fresh = _ask(c, scan, "customer")
    _finish(db, fresh)
    assert fresh not in list(db.scalars(report_pdf.expired(utcnow())))
    assert fresh in list(db.scalars(report_pdf.expired(utcnow() + timedelta(days=2))))


def test_asking_again_replaces_the_finished_file(db: Session) -> None:
    c, scan = _ready(db)
    first = _ask(c, scan)
    _finish(db, first)
    second = _ask(c, scan)
    assert second != first
    db.expire_all()
    assert db.get(ReportPdf, first) is None


def test_cancel_a_waiting_and_a_running_pdf(db: Session) -> None:
    c, scan = _ready(db)
    waiting = _ask(c, scan)
    r = c.delete(f"/api/reports/{scan.id}/pdf/{waiting}")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    running = _ask(c, scan, "customer")
    job = next(j for j in db.scalars(select(Job)) if j.payload.get("pdf_id") == running)
    job.status = "running"
    _start(db, running)
    r = c.delete(f"/api/reports/{scan.id}/pdf/{running}")
    assert r.json()["status"] == "cancelling"  # the worker stops Chromium and ends it
    assert c.delete(f"/api/reports/{scan.id}/pdf/9999").status_code == 404


def test_a_pdf_whose_worker_died_shows_as_failed(db: Session) -> None:
    c, scan = _ready(db)
    pdf_id = _ask(c, scan)
    job = db.scalar(select(Job).where(Job.kind == report_pdf.KIND))
    assert job is not None
    _start(db, pdf_id)
    job.status = "failed"  # what worker.queue.reap_stale does to a job out of attempts
    db.commit()
    shown = c.get(f"/api/reports/{scan.id}/pdf").json()[0]
    assert shown["status"] == "failed"
    assert shown["error"] == report_pdf.WORKER_GONE
    # And a new one can be asked for.
    assert _ask(c, scan) != pdf_id


def test_a_large_report_writes_out_only_the_worst_findings() -> None:
    rows = [
        {"key": f"k{i}", "severity": "info" if i % 2 else "medium", "points": i} for i in range(10)
    ]
    report = {"groups": [{"subgroups": [{"rows": rows}]}]}
    assert report_pdf.detail_cut(report, limit=10) is None
    cut = report_pdf.detail_cut(report, limit=4)
    assert cut == {"keys": ["k8", "k6", "k4", "k2"], "listed_only": 6}
