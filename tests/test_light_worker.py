"""Tests for the light worker: it only takes small jobs, so alerts, health and hourly checks keep
running while the main worker is busy with a long scan, and it never takes a heavy tool's job. It
takes back its own jobs after a restart (and never the main worker's long ones), and queues
health and hosting checks alone when it runs.

Uses: worker.queue, worker.light, worker.main, worker.scheduling, worker.housekeeping.
Used by: pytest.
"""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Server
from app.services.settings import set_setting
from core.checks import CHECKS
from core.config import get_settings
from worker import housekeeping as worker_housekeeping
from worker import light
from worker import main as worker_main
from worker import scheduling as worker_scheduling
from worker.jobs.server import hostaudit
from worker.queue import claim, enqueue

COMPOSE = Path(__file__).resolve().parent.parent / "docker-compose.yml"


class _Stop(BaseException):
    """Ends a worker's endless loop after one pass; `except Exception` lets it through."""


def _stop(*_args: object, **_kwargs: object) -> bool:
    raise _Stop


@pytest.fixture
def light_worker_runs(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("LIGHT_WORKER_RUNS", "1")
    get_settings.cache_clear()
    yield
    monkeypatch.delenv("LIGHT_WORKER_RUNS")
    get_settings.cache_clear()


def _connected(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """A hosting token and a local server: both timed checks are due."""
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    db.add(Server(name="box", host="box.example", is_local=True))
    set_setting(db, "hetzner_token", "secret-token-value")
    db.commit()


def _queued(db: Session) -> set[str]:
    return set(db.scalars(select(Job.kind)))


def _no_chores(monkeypatch: pytest.MonkeyPatch) -> None:
    """The main worker's housekeeping without the steps that write files or go online."""
    for chore in (
        "sync_gatus_config",
        "refresh_nuclei_templates",
        "refresh_exploit_data",
        "prune_js_cache",
        "daily_cleanup",
        "refresh_geo_db",
    ):
        for module in (worker_housekeeping, worker_scheduling):
            if hasattr(module, chore):
                monkeypatch.setattr(module, chore, lambda *_a, **_k: None)


def test_claim_with_kinds_only_takes_those(db: Session) -> None:
    enqueue(db, "zap_full", {}, heavy=True)
    enqueue(db, "server_health", {"server_id": 1})
    db.commit()
    job = claim(db, kinds=light.LIGHT_KINDS)
    assert job is not None and job.kind == "server_health"
    assert claim(db, kinds=light.LIGHT_KINDS) is None


def test_claim_without_kinds_still_takes_anything(db: Session) -> None:
    enqueue(db, "zap_full", {}, heavy=True)
    db.commit()
    job = claim(db)
    assert job is not None and job.kind == "zap_full"


def test_a_running_heavy_job_doesnt_stop_light_jobs(db: Session) -> None:
    enqueue(db, "zap_full", {}, heavy=True)
    db.commit()
    assert claim(db) is not None  # the main worker is busy with ZAP
    enqueue(db, "deliver_alert", {"alert_id": 1})
    db.commit()
    job = claim(db, kinds=light.LIGHT_KINDS)
    assert job is not None and job.kind == "deliver_alert"


def test_light_kinds_hold_no_check_or_tool() -> None:
    assert not set(light.LIGHT_KINDS) & set(CHECKS)


def test_housekeeping_queues_health_while_the_main_worker_is_busy(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    db.add(Server(name="box", host="box.example", is_local=True))
    db.commit()
    light.housekeeping(db)
    assert db.scalar(select(Job).where(Job.kind == "server_health")) is not None


def test_a_broken_housekeeping_step_doesnt_stop_the_others(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    db.add(Server(name="box", host="box.example", is_local=True))
    db.commit()

    def broken(_: Session) -> None:
        raise RuntimeError("no")

    monkeypatch.setattr(light, "queue_due_cloud_checks", broken)
    light.housekeeping(db)
    assert db.scalar(select(Job).where(Job.kind == "server_health")) is not None


def test_the_light_worker_takes_back_its_own_jobs_when_it_starts(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    enqueue(db, "deliver_alert", {"alert_id": 1})
    db.commit()
    job = claim(db, kinds=light.LIGHT_KINDS)
    assert job is not None and job.status == "running"  # as a crash left it
    monkeypatch.setattr(light, "housekeeping", lambda _db: None)
    monkeypatch.setattr(light, "run_one", _stop)
    with pytest.raises(_Stop):
        light.main()
    db.expire_all()
    assert job.status == "queued" and job.locked_by == ""


def test_a_light_worker_restart_leaves_the_main_workers_long_jobs_running(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ZAP scan runs longer than the queue's stale time, and nothing moves locked_at while
    it runs. The light worker starting must not set it back to queued (it would run twice)."""
    enqueue(db, "zap_full", {}, heavy=True)
    enqueue(db, "code_scan", {})
    db.commit()
    zap = claim(db, "main-worker-box")
    # No Docker: both workers have this machine's name. Still not the light worker's kind.
    code = claim(db)
    assert zap is not None and code is not None
    zap.locked_at = code.locked_at = utcnow() - timedelta(minutes=35)
    db.commit()
    monkeypatch.setattr(light, "housekeeping", lambda _db: None)
    monkeypatch.setattr(light, "run_one", _stop)
    with pytest.raises(_Stop):
        light.main()
    db.expire_all()
    assert (zap.status, zap.locked_by, zap.attempts) == ("running", "main-worker-box", 1)
    assert code.status == "running" and code.attempts == 1


def test_only_the_main_worker_keeps_the_timed_checks_going(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _connected(db, monkeypatch)
    worker_main.queue_light_checks(db)
    assert _queued(db) == {"cloud_check", "server_health", "host_watch", "server_watch"}


def test_with_a_light_worker_the_main_worker_leaves_them_to_it(
    db: Session, monkeypatch: pytest.MonkeyPatch, light_worker_runs: None
) -> None:
    _connected(db, monkeypatch)
    worker_main.queue_light_checks(db)
    assert _queued(db) == set()
    light.housekeeping(db)
    assert {"cloud_check", "server_health"} <= _queued(db)


def test_the_main_workers_loop_uses_that_check(
    db: Session, monkeypatch: pytest.MonkeyPatch, light_worker_runs: None
) -> None:
    _connected(db, monkeypatch)
    _no_chores(monkeypatch)
    monkeypatch.setattr(worker_main, "run_one", _stop)
    with pytest.raises(_Stop):
        worker_main.main()
    assert _queued(db) == set()


def test_a_broken_step_doesnt_stop_the_main_workers_housekeeping_or_its_queue(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _connected(db, monkeypatch)
    _no_chores(monkeypatch)

    def broken(_: Session) -> None:
        raise RuntimeError("no")

    # Two of the first steps of a pass: once they could end it, and no job ran until they worked.
    for step in ("queue_due_scans", "queue_due_audits"):
        monkeypatch.setattr(worker_housekeeping, step, broken)
    monkeypatch.setattr(worker_main, "run_one", _stop)
    with pytest.raises(_Stop):  # the loop got as far as running a job
        worker_main.main()
    assert _queued(db) == {"cloud_check", "server_health", "host_watch", "server_watch"}


def test_a_broken_timed_check_doesnt_stop_the_other(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _connected(db, monkeypatch)

    def broken(_: Session) -> None:
        raise RuntimeError("no")

    monkeypatch.setattr(worker_scheduling, "queue_due_cloud_checks", broken)
    worker_main.queue_light_checks(db)
    assert _queued(db) == {"server_health", "host_watch", "server_watch"}


def test_compose_tells_the_main_worker_about_the_light_one() -> None:
    text = COMPOSE.read_text(encoding="utf-8")
    main_service = text.split("\n  worker:")[1].split("\n  worker-light:")[0]
    assert 'LIGHT_WORKER_RUNS: "1"' in main_service
    assert '["python", "-m", "worker.light"]' in text
