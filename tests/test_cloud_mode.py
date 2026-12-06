"""Tests for cloud mode (the hosted version's one switch, core.cloud_mode): it is read from
SECFLASH_CLOUD, never starts with the dev local-target switch, says so to the dashboard, and
turns off what reads our own box (host-audit, machine health, the local server), each with a
plain message.

Uses: tests.helpers, core (cloud_mode, config),
worker.jobs.server (hostaudit, health). Used by: pytest.
"""

from collections.abc import Iterator

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Job, Server
from core import cloud_mode
from core.config import Settings, get_settings
from tests.helpers import client, setup_admin
from worker.jobs.server import hostaudit
from worker.jobs.server.health import queue_due_health


@pytest.fixture
def hosted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    # These tests make their admin with first-run setup. Hosted closes it, and the management API
    # makes the first admin instead: tests/test_manage_api.py.
    monkeypatch.setattr(cloud_mode, "first_run_setup_open", lambda: True)


@pytest.fixture
def cloud_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SECFLASH_CLOUD", "1")
    cloud_mode.enabled.cache_clear()
    yield
    monkeypatch.delenv("SECFLASH_CLOUD")
    cloud_mode.enabled.cache_clear()


def test_off_unless_the_switch_is_set() -> None:
    assert cloud_mode.enabled() is False
    assert cloud_mode.host_checks_allowed()
    assert cloud_mode.first_run_setup_open() and not cloud_mode.management_api_on()
    assert cloud_mode.attack_checks_by_default() and cloud_mode.internetdb_allowed()


def test_switch_comes_from_the_environment(cloud_env: None) -> None:
    assert cloud_mode.enabled() is True
    assert cloud_mode.management_api_on() and not cloud_mode.first_run_setup_open()
    assert not cloud_mode.attack_checks_by_default() and not cloud_mode.internetdb_allowed()
    assert not cloud_mode.host_checks_allowed()


def test_never_starts_with_the_dev_switch(cloud_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    Settings()  # hosted alone starts
    monkeypatch.setenv("SECFLASH_DEV_ALLOW_LOCAL", "1")
    with pytest.raises(ValidationError, match="SECFLASH_DEV_ALLOW_LOCAL is set together"):
        Settings()


def test_the_dashboard_is_told_it_is_hosted(db: Session, hosted: None) -> None:
    admin = client()
    assert admin.get("/api/install").status_code == 401
    setup_admin(admin)
    assert admin.get("/api/install").json() == {"hosted": True}


def test_our_own_box_is_never_read_or_listed(
    db: Session, hosted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_AUDIT_URL", "http://host-audit:8090")
    monkeypatch.setenv("HOST_AUDIT_TOKEN", "t")
    get_settings.cache_clear()
    assert hostaudit.configured() is False
    with pytest.raises(hostaudit.HostAuditError, match="not part of the hosted version"):
        hostaudit.run_health()
    # A local row left from before the switch: no health job, and it isn't listed.
    db.add(Server(name="This server", host="box.example", is_local=True))
    db.commit()
    queue_due_health(db)
    assert db.scalar(select(Job)) is None
    admin = client()
    setup_admin(admin)
    admin.post("/api/servers", json={"name": "web", "host": "web.example.com"})
    assert [s["name"] for s in admin.get("/api/servers").json()] == ["web"]
    monkeypatch.setattr(cloud_mode, "enabled", lambda: False)
    assert [s["is_local"] for s in admin.get("/api/servers").json()] == [True, False]
    assert hostaudit.configured() is True
