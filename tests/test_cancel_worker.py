"""Tests that cancelling a scan stops its running job in the worker: a subprocess tool is killed
and the job saves nothing (a killed scanner must not read as "all fixed"), ZAP is stopped through
zap-control, the job ends "cancelled" without a retry, the scan ends "cancelled", the heavy
slot is free again, and a killed tool's caller sees the kill signal, not exit code 0.

Uses: worker.main.run_one (with a short cancel poll), worker.cancel, app.services.scans,
tests.conftest (fake_zap). Used by: pytest.
"""

import signal
import subprocess
import sys
import threading
import time
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.models import App, Finding, Job, Scan
from app.services.findings import record_results
from app.services.scans import cancel_scan
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker import queue
from worker.cancel import kill_children
from worker.jobs.base import JobContext
from worker.jobs.save import save
from worker.main import run_one

# A tool killed on POSIX exits with minus the signal's number. Windows has no signals: there a
# terminated process exits with a plain code, and signal.SIGKILL doesn't exist.
posix_only = pytest.mark.skipif(
    sys.platform == "win32",
    reason="asserts POSIX signal exit codes (-SIGTERM, -SIGKILL), which Windows doesn't have",
)


def _cancel_when(started: threading.Event, scan_id: int) -> threading.Thread:
    """Cancel the scan from another session (as the API would) once the job's tool runs."""

    def go() -> None:
        assert started.wait(20)
        time.sleep(0.5)
        with get_sessionmaker()() as other:
            scan = other.get(Scan, scan_id)
            assert scan is not None
            cancel_scan(other, scan)
            other.commit()

    t = threading.Thread(target=go)
    t.start()
    return t


@posix_only
def test_cancel_kills_the_running_tool_and_keeps_issues_open(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    item = FindingIn(
        check_id="headers.csp",
        category=Category.security,
        severity=Severity.medium,
        title="No CSP",
        location="https://shop.example/",
    )
    finding_id = record_results(db, app, "headers", [item]).new[0].id
    db.commit()
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers", "tls"]}).json()[
        "id"
    ]
    started = threading.Event()
    seen: dict[str, Any] = {}

    def slow_scanner(ctx: JobContext) -> None:
        started.set()
        proc = subprocess.run(  # noqa: S603  # a stand-in for nuclei and friends
            [sys.executable, "-c", "import time; time.sleep(60)"], check=False
        )
        seen["returncode"] = proc.returncode
        save(ctx, "headers", [], {})  # would mark every open headers issue fixed

    monkeypatch.setattr("worker.main.handlers", lambda: {"headers": slow_scanner})
    t = _cancel_when(started, scan_id)
    t0 = time.monotonic()
    assert run_one(db, cancel_poll=0.2)
    took = time.monotonic() - t0
    t.join()

    assert took < 30, f"the job took {took:.0f} s: its tool wasn't stopped"
    assert seen["returncode"] == -signal.SIGTERM  # killed, not finished
    db.expire_all()
    jobs = {j.kind: j for j in db.query(Job).filter_by(scan_id=scan_id)}
    assert jobs["headers"].status == "cancelled" and jobs["headers"].attempts == 1  # no retry
    assert jobs["tls"].status == "cancelled"  # dropped while queued
    scan = db.get(Scan, scan_id)
    assert scan is not None and scan.status == "cancelled"
    finding = db.get(Finding, finding_id)
    assert finding is not None and finding.status == "open"  # nothing was saved
    assert run_one(db) is False


def test_cancel_stops_zap_through_zap_control_and_frees_the_heavy_slot(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    from worker.jobs import zap, zapcontrol

    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_baseline"]}).json()["id"]
    started, stopped = threading.Event(), threading.Event()

    def zap_runs(plan_path: str, timeout: int) -> dict[str, object]:
        started.set()
        assert stopped.wait(20), "zap-control was never asked to stop ZAP"
        return {"exit": 137, "log": "", "oom_killed": False}  # killed by the stop

    def stop() -> bool:
        stopped.set()
        return True

    monkeypatch.setattr(zap, "run_zap_plan", zap_runs)
    monkeypatch.setattr(zapcontrol, "stop_zap", stop)
    t = _cancel_when(started, scan_id)
    assert run_one(db, cancel_poll=0.2)
    t.join()

    assert stopped.is_set()
    db.expire_all()
    job = db.query(Job).filter_by(scan_id=scan_id).one()
    assert job.status == "cancelled"
    scan = db.get(Scan, scan_id)
    assert scan is not None and scan.status == "cancelled"
    # The heavy slot is free: the next heavy job is claimed at once.
    queue.enqueue(db, "page_visit", heavy=True)
    db.commit()
    nxt = queue.claim(db)
    assert nxt is not None and nxt.kind == "page_visit"


@posix_only
def test_kill_children_leaves_the_exit_status_to_the_tool_s_caller() -> None:
    # kill_children must not reap: if it did, the caller's wait() would get ECHILD and report a
    # clean exit 0 for a tool that was killed.
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    t0 = time.monotonic()
    assert kill_children(grace=5) >= 1
    assert time.monotonic() - t0 < 5
    assert proc.wait(timeout=5) == -signal.SIGTERM


@posix_only
def test_kill_children_kills_a_tool_that_ignores_terminate() -> None:
    proc = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-c",
            "import signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
            " print('ready', flush=True); time.sleep(60)",
        ],
        stdout=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stdout.readline().strip() == b"ready"
    kill_children(grace=0.5)
    assert proc.wait(timeout=5) == -signal.SIGKILL
