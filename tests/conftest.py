"""Pytest fixtures: a clean test database per test, an API client, the fake test site and a fake
zap-control.

Uses: alembic, SQLAlchemy, fastapi.testclient, tests.site.server, worker.jobs.zap.
Used by: every test. Needs TEST_DATABASE_URL (a throwaway Postgres database).
"""

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

TEST_DB = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+psycopg://postgres@127.0.0.1:5432/secflash_test"
)
os.environ["DATABASE_URL"] = TEST_DB
os.environ.setdefault("SECFLASH_SECRET_KEY", "x0Yd3bVZ3Q3m3yX4sHfHk3m6m2l7zH1qkQ0bY8n2p5Q=")
os.environ.setdefault("COOKIE_SECURE", "false")

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.db import get_engine, get_sessionmaker  # noqa: E402
from core.config import get_settings  # noqa: E402
from tests.site.server import FakeSite  # noqa: E402


@pytest.fixture(scope="session")
def _migrated() -> None:
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option(
        "script_location", os.path.join(os.path.dirname(__file__), "..", "api", "migrations")
    )
    command.upgrade(cfg, "head")


@pytest.fixture
def db(_migrated: None) -> Iterator[Session]:
    engine = get_engine()
    with engine.begin() as conn:
        tables = conn.execute(
            text(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' "
                "AND tablename <> 'alembic_version'"
            )
        ).scalars()
        names = ", ".join(f'"{t}"' for t in tables)
        if names:
            conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    session = get_sessionmaker()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def allow_local(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Turn on the dev-only SSRF exception so checks can reach the fake test site."""
    monkeypatch.setenv("SECFLASH_DEV_ALLOW_LOCAL", "1")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def bad_app() -> Iterator[FakeSite]:
    with (
        FakeSite("bad") as tp,
        FakeSite("bad", third_party_origin=tp.url.replace("127.0.0.1", "localhost")) as app,
    ):
        yield app


@pytest.fixture(autouse=True)
def _data_dir(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path) + "/uploads")  # uploaded files, per test
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path) + "/backups")  # backup files, per test
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _no_hibp(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never call Have I Been Pwned in tests (the setup password is a known-breached xkcd one).
    Default: not breached. Breach tests override this with their own monkeypatch."""
    monkeypatch.setattr("app.routes.auth.is_breached", lambda _pw: False)


@pytest.fixture(autouse=True)
def _every_alert_kind_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests run with every alert kind on, so a check's alert shows without a setup step. The
    kinds a new install leaves off (alerts.DEFAULT_OFF) are tested in tests/test_alert_topics.py,
    which puts the real defaults back. The two kinds added last stay off, as do the parts in
    alert_topics.OPT_IN: on, a scan with a medium finding would alert in every older test, and
    the worker's housekeeping would ask Gatus for response times. Their own tests switch them on."""
    monkeypatch.setattr("app.services.alerts.DEFAULT_OFF", frozenset({"app_slow", "new_medium"}))


@pytest.fixture(autouse=True)
def _no_image_downloads(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a code scan in a test have Trivy pull a base image from a registry, also where
    Trivy is installed (CI). tests/test_cloud_setup_images.py puts the real function back and
    fakes Trivy itself. No registry is asked for an image's tags either: the list is empty unless
    a test (tests/test_cloud_setup_newer.py) gives one."""
    from worker.jobs.cloud_setup import images, tag_list

    def off(ref: object, scratch: object, mode: str = images.PLAIN) -> dict[str, Any]:
        raise images.TrivyFailed("Base images aren't read in tests.")

    monkeypatch.setattr(images, "run_trivy", off)
    monkeypatch.setattr(tag_list, "list_tags", lambda registry, path: [])


@pytest.fixture(autouse=True)
def _no_vulnrichment_downloads(monkeypatch: pytest.MonkeyPatch) -> None:
    """A scan or a threat sync in a test never asks GitHub for CISA's Vulnrichment notes; the
    notes a test needs are written to the data folder (tests/test_attack_notes.py)."""
    from worker.jobs.security import vulnrichment
    from worker.jobs.threats import intel

    monkeypatch.setattr(vulnrichment, "fill_for_scan", lambda cves: None)
    monkeypatch.setattr(intel, "refresh_notes", lambda db, client: 0)


@pytest.fixture(scope="session")
def mcp_http() -> Iterator[TestClient]:
    """A client with the app's lifespan running. The MCP session manager can start only once per
    process, so every MCP test shares this one."""
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def good_app() -> Iterator[FakeSite]:
    with FakeSite("good") as app:
        yield app


def _zap_report(base: str, alerts: dict[str, str]) -> dict[str, object]:
    return {
        "site": [
            {
                "@name": base,
                "alerts": [
                    {
                        "pluginid": pid,
                        "name": name,
                        "riskcode": "2",
                        "confidence": "2",
                        "instances": [{"uri": base + "/", "method": "GET"}],
                    }
                    for pid, name in alerts.items()
                ],
            }
        ]
    }


@pytest.fixture
def fake_zap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_local: None
) -> Iterator[dict[str, Any]]:
    """Point the worker at a fake zap-control. Each run takes the next (passive alerts, active
    alerts) from `state["runs"]` and writes every report the plan asks for: one before the active
    scan gets the passive alerts, one after it both (a baseline plan has no active scan).
    `state["result"]` is what zap-control answers; `state["work"]` the shared work folder."""
    from worker.jobs import zap
    from worker.jobs.guard_proxy import GuardProxy

    work = tmp_path / "zap"
    monkeypatch.setenv("ZAP_CONTROL_URL", "http://zap-control.test")
    monkeypatch.setenv("ZAP_WORK_DIR", str(work))
    get_settings.cache_clear()
    # The real proxy binds 0.0.0.0 for the ZAP container; loopback is enough here.
    monkeypatch.setattr(zap, "GuardProxy", lambda allows, ports, host="": GuardProxy(allows, ports))
    state: dict[str, Any] = {"runs": [], "base": "", "result": {"exit": 0}, "work": work}

    def run(plan_path: str, timeout: int) -> dict[str, object]:
        plan = json.loads((work / Path(plan_path).name).read_text(encoding="utf-8"))
        passive, active = state["runs"].pop(0)
        after_active = False
        for job in plan["jobs"]:
            after_active = after_active or job["type"] == "activeScan"
            if job["type"] == "report":
                alerts = {**passive, **(active if after_active else {})}
                out = work / (job["parameters"]["reportFile"] + ".json")
                out.write_text(json.dumps(_zap_report(state["base"], alerts)), encoding="utf-8")
        return dict(state["result"])

    monkeypatch.setattr(zap, "run_zap_plan", run)
    yield state
