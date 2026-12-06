"""Tests for retrying, cancelling and deleting scans through the API: a retry runs the same checks
with the same options (attack-style ones refused for MCP), cancelling a queued scan drops its jobs
at once and the worker never claims them, a running one waits for its worker in "cancelling",
deleting a finished scan keeps its issues and their history while its report answers not found.
The worker side of stopping a running job is in test_cancel_worker.

Uses: the API client, app.services (scans, findings), worker.queue. Used by: pytest.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Finding, FindingEvent, Job, Scan
from app.services.findings import record_results
from app.services.scans import ScanRefused, retry_scan
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from worker import queue
from worker.main import run_one


def _app(c: TestClient) -> int:
    return int(c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])


def _finish(db: Session, scan_id: int, statuses: dict[str, str]) -> Scan:
    """Mark the scan's jobs as given and close it like the worker does."""
    from app.services.scans import maybe_close_scan

    for job in db.query(Job).filter_by(scan_id=scan_id):
        job.status = statuses.get(job.kind, "done")
    scan = db.get(Scan, scan_id)
    assert scan is not None
    maybe_close_scan(db, scan)
    db.commit()
    return scan


def test_retry_runs_the_same_checks_with_the_same_options(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = _app(c)
    body = {
        "app_id": app_id,
        "kinds": ["headers", "speed", "zap_baseline"],
        "options": {"speed": {"strategy": "desktop"}, "zap_baseline": {"max_minutes": 5}},
    }
    scan_id = c.post("/api/scans", json=body).json()["id"]
    scan = _finish(db, scan_id, {"speed": "failed"})
    assert scan.status == "done" and scan.summary["failed_checks"] == ["speed"]  # partial

    r = c.post(f"/api/scans/{scan_id}/retry")
    assert r.status_code == 201, r.text
    new = r.json()
    assert new["id"] != scan_id and new["summary"]["retry_of"] == scan_id
    assert new["summary"]["kinds"] == ["headers", "speed", "zap_baseline"]
    jobs = {j.kind: j for j in db.query(Job).filter_by(scan_id=new["id"])}
    assert set(jobs) == {"headers", "speed", "zap_baseline"}
    assert jobs["speed"].payload["options"] == {"strategy": "desktop"}
    assert jobs["zap_baseline"].payload["options"]["max_minutes"] == 5
    events = c.get("/api/events", params={"kind": "scan_started"}).json()
    assert any(f"retry of #{scan_id}" in e["message"] for e in events)


def test_retry_refuses_a_clean_or_live_scan_and_attacks_for_mcp(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = _app(c)
    live = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).json()["id"]
    assert c.post(f"/api/scans/{live}/retry").status_code == 400  # still queued
    _finish(db, live, {})
    assert c.post(f"/api/scans/{live}/retry").status_code == 400  # done, nothing failed
    attack = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers", "load_test"]})
    scan = _finish(db, attack.json()["id"], {"headers": "failed", "load_test": "failed"})
    assert scan.status == "failed"
    with pytest.raises(ScanRefused, match="attack-style"):
        retry_scan(db, scan, allow_attack=False)  # how an MCP tool would call it
    # The dashboard asks after its warning, so the attack check runs again.
    assert c.post(f"/api/scans/{scan.id}/retry").status_code == 201


def test_cancel_a_queued_scan_drops_its_jobs(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = _app(c)
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers", "tls"]}).json()[
        "id"
    ]
    r = c.post(f"/api/scans/{scan_id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    db.expire_all()
    assert {j.status for j in db.query(Job).filter_by(scan_id=scan_id)} == {"cancelled"}
    scan = db.get(Scan, scan_id)
    assert scan is not None
    assert sorted(scan.summary["cancelled_checks"]) == ["headers", "tls"]
    assert run_one(db) is False  # nothing left to claim
    assert c.post(f"/api/scans/{scan_id}/cancel").status_code == 409  # already over
    assert c.post(f"/api/scans/{scan_id}/retry").status_code == 201  # a cancelled one can rerun
    events = c.get("/api/events", params={"kind": "scan_cancelled"}).json()
    assert events and events[0]["actor"] == "user"


def test_cancel_a_running_scan_waits_for_its_worker(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = _app(c)
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["page_visit", "tls"]}).json()[
        "id"
    ]
    running = queue.claim(db)
    assert running is not None and running.kind == "page_visit"
    r = c.post(f"/api/scans/{scan_id}/cancel")
    assert r.json()["status"] == "cancelling"
    db.expire_all()
    jobs = {j.kind: j.status for j in db.query(Job).filter_by(scan_id=scan_id)}
    assert jobs == {"page_visit": "running", "tls": "cancelled"}
    # A follow-up queued by the stopping job is never claimed.
    queue.enqueue(db, "js_checks", {"app_id": app_id}, scan_id=scan_id)
    db.commit()
    assert queue.claim(db) is None
    # The worker died meanwhile: reaping cancels the job instead of running it again.
    from worker.main import reap

    reap(db, mine=running.locked_by)
    db.expire_all()
    scan = db.get(Scan, scan_id)
    assert scan is not None and scan.status == "cancelled"
    assert {j.status for j in db.query(Job).filter_by(scan_id=scan_id)} == {"cancelled"}
    assert queue.claim(db) is None  # and the heavy slot is free: nothing runs


def test_delete_a_finished_scan_keeps_its_issues(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = _app(c)
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).json()["id"]
    app = db.get(App, app_id)
    scan = db.get(Scan, scan_id)
    assert app is not None and scan is not None
    item = FindingIn(
        check_id="headers.csp",
        category=Category.security,
        severity=Severity.medium,
        title="No CSP",
        location="https://shop.example/",
    )
    finding_id = record_results(db, app, "headers", [item], scan=scan).new[0].id
    db.commit()
    _finish(db, scan_id, {})
    assert c.get(f"/api/reports/{scan_id}").status_code == 200

    assert c.delete(f"/api/scans/{scan_id}").status_code == 204
    assert c.get(f"/api/scans/{scan_id}").status_code == 404
    assert c.get(f"/api/reports/{scan_id}").status_code == 404
    db.expire_all()
    finding = db.get(Finding, finding_id)
    assert finding is not None and finding.status == "open" and finding.scan_id == scan_id
    # In Trash the report still stands; deleted for good, the issue only loses the link to it.
    assert c.delete(f"/api/trash/report/{scan_id}").status_code == 204
    db.expire_all()
    finding = db.get(Finding, finding_id)
    assert finding is not None and finding.status == "open" and finding.scan_id is None
    assert db.query(FindingEvent).filter_by(finding_id=finding_id).count() == 1
    assert db.query(Job).filter_by(scan_id=scan_id).count() == 0
    events = c.get("/api/events", params={"kind": "scan_deleted"}).json()
    assert events and f"#{scan_id}" in events[0]["message"]
    assert c.delete(f"/api/scans/{scan_id}").status_code == 404
