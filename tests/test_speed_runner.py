"""Tests for the speed test's parallel PageSpeed runner: calls run side by side (never more than
the pool size), outcomes come back in call order whatever order they finish in, each call's
error is kept, a 429 is retried after a pause, and a cancelled scan stops the calls not yet
started. Also a whole speed job against fake PSI answers, cancelled midway.

Uses: worker.jobs.speed_runner, worker.cancel, worker.main.run_one, respx, the db fixture.
Used by: pytest.
"""

import random
import threading
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.models import App, AppPage, Job, Scan, SpeedRun
from app.services.projects import default_project
from app.services.scans import cancel_scan
from tests.helpers import client, setup_admin
from tests.test_speed import psi
from worker import cancel
from worker.jobs import speed_runner
from worker.jobs.speed import CRUX_URL, PSI_URL
from worker.jobs.speed_runner import Call, PsiError, run_calls
from worker.main import run_one

CALLS = [
    Call(s, f"https://x.test/{p}", n)
    for s in ("mobile", "desktop")
    for p in "abc"
    for n in (0, 1, 2)
]


def test_calls_run_side_by_side_and_come_back_in_call_order() -> None:
    lock = threading.Lock()
    live = {"now": 0, "most": 0}

    def measure(c: Call) -> dict[str, Any]:
        with lock:
            live["now"] += 1
            live["most"] = max(live["most"], live["now"])
        time.sleep(random.uniform(0.01, 0.08))  # noqa: S311  # finish in a shuffled order
        with lock:
            live["now"] -= 1
        return {"score": 50, "who": (c.strategy, c.page, c.run)}

    out = run_calls(CALLS, measure, workers=4)
    assert [o.call for o in out] == CALLS
    assert [o.result["who"] for o in out if o.result] == [
        (c.strategy, c.page, c.run) for c in CALLS
    ]
    assert 1 < live["most"] <= 4


def test_default_pool_is_ten() -> None:
    assert speed_runner.CONCURRENCY == 10


def test_each_error_stays_with_its_call() -> None:
    def measure(c: Call) -> dict[str, Any]:
        if c.page.endswith("/b"):
            raise PsiError(500, "Lighthouse returned error")
        if c.page.endswith("/c") and c.run == 1:
            raise httpx.ConnectTimeout("timed out")
        return {"score": 80}

    out = run_calls(CALLS, measure)
    errors = [o for o in out if o.error]
    assert {o.call.page[-1] for o in errors} == {"b", "c"}
    assert all(o.result is None for o in errors)
    b = next(o for o in errors if o.call.page.endswith("/b"))
    assert b.error == "https://x.test/b (mobile): PageSpeed Insights 500: Lighthouse returned error"
    assert sum(1 for o in out if o.result) == len(CALLS) - 6 - 2


def test_429_is_retried_after_a_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(speed_runner, "RETRY_429_SECONDS", (0.01, 0.01))
    tries: dict[Call, int] = {}
    lock = threading.Lock()

    def measure(c: Call) -> dict[str, Any]:
        with lock:
            tries[c] = tries.get(c, 0) + 1
            n = tries[c]
        if c.page.endswith("/a") and n <= 2:
            raise PsiError(429, "Quota exceeded")
        if c.page.endswith("/b"):
            raise PsiError(429, "Quota exceeded")  # never lets up
        return {"score": 90}

    out = run_calls(CALLS, measure)
    a = [o for o in out if o.call.page.endswith("/a")]
    assert all(o.result == {"score": 90} and o.error is None for o in a)
    assert all(tries[o.call] == 3 for o in a)  # two 429s, then a good answer
    b = [o for o in out if o.call.page.endswith("/b")]
    assert all(o.result is None and "429" in (o.error or "") for o in b)
    assert all(tries[o.call] == 3 for o in b)  # tried, then retried twice, then given up
    assert all(tries[o.call] == 1 for o in out if o.call.page.endswith("/c"))


def test_cancel_stops_the_calls_not_started(monkeypatch: pytest.MonkeyPatch) -> None:
    watch = SimpleNamespace(cancelled=threading.Event())
    monkeypatch.setattr(cancel, "_current", watch)
    started: list[Call] = []
    lock = threading.Lock()

    def measure(c: Call) -> dict[str, Any]:
        with lock:
            started.append(c)
            if len(started) == 2:
                watch.cancelled.set()  # the scan is cancelled while the first calls run
        time.sleep(0.2)
        return {"score": 1}

    t0 = time.monotonic()
    with pytest.raises(cancel.JobCancelled):
        run_calls(CALLS, measure, workers=2)
    assert time.monotonic() - t0 < 3
    time.sleep(0.5)  # anything still in flight finishes; nothing new starts
    assert len(started) <= 4 < len(CALLS)


def test_cancel_during_a_429_pause_ends_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(speed_runner, "RETRY_429_SECONDS", (30.0, 30.0))
    watch = SimpleNamespace(cancelled=threading.Event())
    monkeypatch.setattr(cancel, "_current", watch)

    def measure(c: Call) -> dict[str, Any]:
        watch.cancelled.set()
        raise PsiError(429, "slow down")

    t0 = time.monotonic()
    with pytest.raises(cancel.JobCancelled):
        run_calls(CALLS[:3], measure)
    assert time.monotonic() - t0 < 5


@respx.mock
def test_a_cancelled_speed_job_stops_and_saves_nothing(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("worker.jobs.speed.check_url_resolved", lambda *_a, **_k: ["1.2.3.4"])
    monkeypatch.setattr(speed_runner, "CONCURRENCY", 2)
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    for p in ("", "pricing", "blog"):
        app.pages.append(AppPage(url=f"https://example.com/{p}", label=""))
    db.add(app)
    db.commit()
    started = threading.Event()

    def slow(_req: httpx.Request) -> httpx.Response:
        started.set()
        time.sleep(0.5)
        return httpx.Response(200, json=psi(0.9, 1500))

    psi_route = respx.get(PSI_URL).mock(side_effect=slow)
    respx.post(CRUX_URL).mock(return_value=httpx.Response(404, json={}))
    scan_id = c.post("/api/scans", json={"app_id": app.id, "kinds": ["speed"]}).json()["id"]

    def go() -> None:
        assert started.wait(20)
        with get_sessionmaker()() as other:
            scan = other.get(Scan, scan_id)
            assert scan is not None
            cancel_scan(other, scan)
            other.commit()

    t = threading.Thread(target=go)
    t.start()
    assert run_one(db, cancel_poll=0.1)
    t.join()
    db.expire_all()
    job = db.query(Job).filter_by(scan_id=scan_id).one()
    assert job.status == "cancelled"
    assert psi_route.call_count < 18  # 3 pages x 2 devices x 3 runs were never all made
    assert db.query(SpeedRun).filter_by(app_id=app.id).count() == 0
