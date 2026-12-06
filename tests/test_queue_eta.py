"""Tests for a queued report's place in the queue and its rough wait: the place counts the
unfinished reports ahead, the wait adds the median past run of each check still to run (what is
left of a running one), a check that never ran before gives no estimate, cancelled reports and
finished ones are left out, and GET /api/scans, GET /api/scans/:id and MCP get_scans carry it.

Uses: app.services.queue_eta, the API client, tests.mcp_helpers (_call, _token). Used by: pytest.
"""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Scan
from app.services.queue_eta import kind_medians
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _token


def _history(db: Session, kind: str, seconds: list[int]) -> None:
    """Finished runs of `kind` that took these many seconds."""
    end = utcnow() - timedelta(hours=1)
    for s in seconds:
        db.add(
            Job(
                kind=kind,
                status="done",
                attempts=1,
                locked_at=end - timedelta(seconds=s),
                finished_at=end,
            )
        )
    db.commit()


def _start(c: TestClient, app_id: int, kinds: list[str]) -> int:
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": kinds})
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def test_medians_use_recent_finished_runs_only(db: Session) -> None:
    _history(db, "headers", [10, 20, 90])
    db.add(
        Job(kind="headers", status="failed", attempts=2, locked_at=utcnow(), finished_at=utcnow())
    )
    old = utcnow() - timedelta(days=90)
    db.add(Job(kind="tls", status="done", attempts=1, locked_at=old, finished_at=old))
    db.commit()
    assert kind_medians(db, {"headers", "tls"}) == {"headers": 20}


def test_place_and_wait_of_queued_reports(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    _history(db, "headers", [10, 20, 30])  # median 20 s
    _history(db, "tls", [40])
    first = _start(c, app_id, ["headers", "tls"])
    second = _start(c, app_id, ["headers"])

    one = c.get(f"/api/scans/{first}").json()
    assert (one["queue_position"], one["eta_seconds"]) == (1, 60)
    two = c.get(f"/api/scans/{second}").json()
    assert (two["queue_position"], two["eta_seconds"]) == (2, 80)  # waits for the first one
    listed = {s["id"]: s for s in c.get("/api/scans").json()}
    assert listed[second]["queue_position"] == 2 and listed[second]["eta_seconds"] == 80

    # The first one's headers check has run 15 s of its usual 20: 5 s of it is left.
    job = db.query(Job).filter_by(scan_id=first, kind="headers").one()
    job.status, job.locked_at = "running", utcnow() - timedelta(seconds=15)
    scan = db.get(Scan, first)
    assert scan is not None
    scan.status = "running"
    db.commit()
    running = c.get(f"/api/scans/{first}").json()
    assert running["queue_position"] is None and running["eta_seconds"] is None  # not queued
    two = c.get(f"/api/scans/{second}").json()
    assert two["queue_position"] == 2 and 64 <= two["eta_seconds"] <= 66

    # Cancelling the first one takes it out of the line.
    assert c.post(f"/api/scans/{first}/cancel").status_code == 200
    two = c.get(f"/api/scans/{second}").json()
    assert (two["queue_position"], two["eta_seconds"]) == (1, 20)


def test_no_estimate_without_history(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    _history(db, "headers", [10])
    first = _start(c, app_id, ["email_dns"])  # never ran before
    second = _start(c, app_id, ["headers"])
    assert c.get(f"/api/scans/{first}").json()["eta_seconds"] is None
    two = c.get(f"/api/scans/{second}").json()
    assert two["queue_position"] == 2 and two["eta_seconds"] is None  # the one ahead is unknown


def test_mcp_get_scans_carries_the_place(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    _history(db, "headers", [30])
    scan_id = _start(c, app_id, ["headers"])
    ok, one = _call(mcp_http, token, "get_scans", scan_id=scan_id)
    assert ok and one["queue_position"] == 1 and one["eta_seconds"] == 30
    ok, listed = _call(mcp_http, token, "get_scans", app_id=app_id)
    assert ok and listed["scans"][0]["queue_position"] == 1
