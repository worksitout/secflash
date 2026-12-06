"""Tests for the Postgres job queue: claim order, heavy-job exclusivity, retries, reaping.

Uses: worker.queue, the db fixture. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Scan
from tests.helpers import client, setup_admin
from worker import queue
from worker.main import reap


def test_claim_in_order_and_finish(db: Session) -> None:
    a = queue.enqueue(db, "a")
    b = queue.enqueue(db, "b")
    db.commit()
    got = queue.claim(db, "w1")
    assert got is not None and got.id == a.id and got.status == "running"
    queue.finish(db, got)
    got2 = queue.claim(db, "w1")
    assert got2 is not None and got2.id == b.id
    assert queue.claim(db, "w1") is None


def test_only_one_heavy_job_runs(db: Session) -> None:
    h1 = queue.enqueue(db, "page_visit", heavy=True)
    h2 = queue.enqueue(db, "page_visit", heavy=True)
    light = queue.enqueue(db, "headers")
    db.commit()
    first = queue.claim(db)
    assert first is not None and first.id == h1.id
    second = queue.claim(db)
    assert second is not None and second.id == light.id  # h2 waits
    assert queue.claim(db) is None
    queue.finish(db, first)
    third = queue.claim(db)
    assert third is not None and third.id == h2.id


def test_load_test_runs_after_every_other_job_of_its_scan(db: Session) -> None:
    # Queued first, the load test still waits for the rest of the scan, follow-ups queued later
    # and retries included, so nothing after it scans a block page.
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    kinds = ["load_test", "page_visit", "headers"]
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": kinds}).json()["id"]
    other_scan = c.post("/api/scans", json={"app_id": app_id, "kinds": ["tls"]}).json()["id"]

    visit = queue.claim(db)
    assert visit is not None and visit.kind == "page_visit"
    # page_visit queues its follow-up checks while it runs.
    queue.enqueue(db, "js_checks", {"app_id": app_id}, scan_id=scan_id)
    db.commit()
    queue.finish(db, visit)
    headers = queue.claim(db)
    assert headers is not None and headers.kind == "headers"
    queue.fail(db, headers, "boom")  # retried in a minute: still part of the scan
    rest = [queue.claim(db), queue.claim(db)]
    assert {j.kind for j in rest if j} == {"tls", "js_checks"}
    assert rest[0] is not None and rest[0].scan_id == other_scan  # another scan isn't held up
    for j in rest:
        assert j is not None
        queue.finish(db, j)
    assert queue.claim(db) is None  # the headers retry is due later; the load test waits
    headers.run_after = utcnow() - timedelta(seconds=1)
    db.commit()
    again = queue.claim(db)
    assert again is not None and again.kind == "headers"
    queue.finish(db, again)
    last = queue.claim(db)
    assert last is not None and last.kind == "load_test" and last.scan_id == scan_id


def test_fail_retries_then_gives_up(db: Session) -> None:
    queue.enqueue(db, "x", max_attempts=2)
    db.commit()
    job = queue.claim(db)
    assert job is not None
    queue.fail(db, job, "boom")
    assert job.status == "queued"
    job.run_after = utcnow() - timedelta(seconds=1)
    db.commit()
    job = queue.claim(db)
    assert job is not None and job.attempts == 2
    queue.fail(db, job, "boom again")
    assert job.status == "failed"


def test_reap_stale(db: Session) -> None:
    queue.enqueue(db, "x")
    db.commit()
    job = queue.claim(db)
    assert job is not None
    job.locked_at = utcnow() - timedelta(hours=2)
    db.commit()
    assert [j.id for j in queue.reap_stale(db)] == [job.id]
    db.refresh(job)
    assert job.status == "queued"


def test_reap_fails_a_job_out_of_attempts_and_closes_its_scan(db: Session) -> None:
    # A job that kills the worker every time (an OOM) must not loop forever.
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).json()["id"]
    job = queue.claim(db, who="worker-a")
    assert job is not None
    job.attempts = job.max_attempts
    db.commit()
    # At start, a worker reaps what it held, however recent.
    reap(db, mine="worker-a")
    db.refresh(job)
    assert job.status == "failed" and "stopped" in job.last_error
    scan = db.get(Scan, scan_id)
    assert scan is not None and scan.status == "failed" and scan.finished_at is not None


def test_reap_leaves_other_workers_recent_jobs(db: Session) -> None:
    queue.enqueue(db, "x")
    db.commit()
    job = queue.claim(db, who="worker-b")
    assert job is not None
    assert queue.reap_stale(db, mine="worker-a") == []
    db.refresh(job)
    assert job.status == "running"


def test_a_starting_worker_takes_back_only_its_own_jobs_however_old(db: Session) -> None:
    # A 35-minute ZAP scan in the main worker: locked_at is when it was claimed, and nothing
    # moves it while the job runs. Another worker starting must leave it running.
    queue.enqueue(db, "zap_full", heavy=True)
    queue.enqueue(db, "deliver_alert")
    db.commit()
    long_job = queue.claim(db, who="main")
    own = queue.claim(db, who="light")
    assert long_job is not None and own is not None
    long_job.locked_at = utcnow() - timedelta(minutes=35)
    db.commit()
    assert [j.id for j in queue.reap_stale(db, mine="light")] == [own.id]
    db.refresh(long_job)
    assert long_job.status == "running" and long_job.locked_by == "main"
    assert long_job.attempts == 1
    # Limited to the kinds that worker takes: the same name on another kind is not its job.
    assert queue.reap_stale(db, mine="main", kinds=["deliver_alert"]) == []
    # A worker that never comes back under its name is still recovered: the main worker's
    # housekeeping takes back whatever has run past the time, whoever held it.
    assert [j.id for j in queue.reap_stale(db)] == [long_job.id]
    db.refresh(long_job)
    assert long_job.status == "queued" and long_job.locked_by == ""
