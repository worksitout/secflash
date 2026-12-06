"""Tests for the hosted version's management API (app.routes.manage) and suspension
(app.services.suspension): the routes are not found outside cloud mode, refuse a wrong or missing
token and a session cookie, lock an address out after too many wrong tokens, and log every call
without the token; the first admin comes from an invite link while public setup is closed; limits
are set and read; a suspended install refuses logins and every other request, stops reports,
timers and uptime, and stays suspended over a restart.

Uses: tests.helpers, app.routes.manage, app.services (limits, suspension, scans), worker (main,
light, jobs.uptime), core (cloud_mode, config). Used by: pytest.
"""

import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_engine, get_sessionmaker, utcnow
from app.main import app as api
from app.models import App, Event, Job, Scan, Server, User
from app.security import manage_token
from app.services import limits, suspension
from app.services.scans import ScanRefused, create_scan
from core import cloud_mode
from core.config import get_settings
from tests.helpers import PASSWORD, client, setup_admin
from worker import light
from worker.jobs.uptime import sync_gatus_config
from worker.main import queue_due_scans, stands_still
from worker.queue import claim, enqueue

TOKEN = "box-token-" + "x" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ROUTES = (
    ("GET", "/manage/v1/health"),
    ("GET", "/manage/v1/version"),
    ("POST", "/manage/v1/first-admin"),
    ("GET", "/manage/v1/limits"),
    ("PUT", "/manage/v1/limits"),
    ("POST", "/manage/v1/suspend"),
    ("POST", "/manage/v1/resume"),
)


@pytest.fixture
def box_token(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SECFLASH_MANAGE_TOKEN", TOKEN)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def hosted(monkeypatch: pytest.MonkeyPatch, box_token: None) -> None:
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)


def _box() -> TestClient:
    """The hosting service: no cookie, no CSRF header, only the box's token."""
    return TestClient(api, headers=AUTH)


def _join(link: str, email: str = "owner@example.com") -> tuple[TestClient, str]:
    c = client()
    start = c.post("/api/auth/totp/start", json={"email": email}).json()
    r = c.post(
        "/api/auth/invites/accept",
        json={
            "token": link.rsplit("/", 1)[1],
            "email": email,
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": pyotp.TOTP(start["secret"]).now(),
        },
    )
    assert r.status_code == 200, r.text
    return c, start["secret"]


def _admin() -> TestClient:
    """A hosted box's admin, made the hosted way."""
    return _join(_box().post("/manage/v1/first-admin").json()["link"])[0]


def _shop_app(db: Session, c: TestClient) -> App:
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    return app


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_not_found_outside_cloud_mode(db: Session, box_token: None, method: str, path: str) -> None:
    r = _box().request(method, path, json={})
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"}


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_refuses_a_missing_or_wrong_token(
    db: Session, hosted: None, method: str, path: str
) -> None:
    for headers in ({}, {"Authorization": "Bearer nope"}, {"Authorization": TOKEN}):
        r = TestClient(api, headers=headers).request(method, path, json={})
        assert r.status_code == 401, (headers, r.text)


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_refuses_a_session_cookie(
    db: Session, box_token: None, monkeypatch: pytest.MonkeyPatch, method: str, path: str
) -> None:
    admin = client()
    setup_admin(admin)
    assert admin.get("/api/auth/me").status_code == 200
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    r = admin.request(method, path, json={})  # a logged-in admin, with the CSRF header
    assert r.status_code == 401
    assert suspension.is_suspended(db) is False and limits.get(db) == limits.Limits()


def test_a_token_too_short_to_be_one_never_works(
    db: Session, hosted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    for weak in ("", "short"):
        monkeypatch.setenv("SECFLASH_MANAGE_TOKEN", weak)
        get_settings.cache_clear()
        r = TestClient(api, headers={"Authorization": f"Bearer {weak}"}).get("/manage/v1/health")
        assert r.status_code == 401


def test_wrong_tokens_lock_the_address_out_but_not_its_logins(db: Session, hosted: None) -> None:
    bad = TestClient(api, headers={"Authorization": "Bearer wrong"})
    for _ in range(manage_token.MAX_REFUSED):
        assert bad.get("/manage/v1/health").status_code == 401
    assert bad.get("/manage/v1/health").status_code == 429
    assert _box().get("/manage/v1/health").status_code == 429  # the right token waits too
    link_free = client().post("/api/auth/login", json={"email": "a@example.com", "password": "x"})
    assert link_free.status_code == 401  # wrong password, not "too many tries"


def test_every_call_is_logged_without_the_token(db: Session, hosted: None) -> None:
    box = _box()
    box.put("/manage/v1/limits", json={"apps": 3})
    box.get("/manage/v1/limits")
    for _ in range(3):
        assert box.get("/manage/v1/health").status_code == 200
        assert box.get("/manage/v1/version").status_code == 200
    TestClient(api, headers={"Authorization": "Bearer wrong-token"}).post("/manage/v1/suspend")
    rows = list(db.scalars(select(Event).where(Event.kind == "manage_call").order_by(Event.id)))
    assert [e.message for e in rows] == [
        'Management API: limits set to {"apps":3}',
        "Management API: limits read",
        "Management API: health read",  # the repeated reads are written once an hour
        "Management API: version read",
        "Management API call refused: wrong or missing token",
    ]
    logged = json.dumps([[e.message, e.data] for e in rows])
    assert TOKEN not in logged and "wrong-token" not in logged
    assert all(e.data.get("ip") for e in rows)


def test_first_admin_comes_from_a_link_and_public_setup_is_closed(
    db: Session, hosted: None
) -> None:
    fresh = client()
    assert fresh.get("/api/auth/setup").json() == {"needs_setup": False}
    start = fresh.post("/api/auth/totp/start", json={"email": "first@example.com"}).json()
    r = fresh.post(
        "/api/auth/setup",
        json={
            "email": "first@example.com",
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": pyotp.TOTP(start["secret"]).now(),
        },
    )
    assert r.status_code == 403 and "set up by its hosting service" in r.json()["detail"]
    assert db.scalar(select(User.id)) is None

    box = _box()
    assert box.get("/manage/v1/health").json()["has_admin"] is False
    old = box.post("/manage/v1/first-admin").json()["link"]
    new = box.post("/manage/v1/first-admin").json()["link"]
    assert "/invite/" in new and new != old
    start = fresh.post("/api/auth/totp/start", json={"email": "first@example.com"}).json()
    body = {
        "token": old.rsplit("/", 1)[1],
        "email": "first@example.com",
        "password": PASSWORD,
        "sealed": start["sealed"],
        "code": pyotp.TOTP(start["secret"]).now(),
    }
    assert fresh.post("/api/auth/invites/accept", json=body).status_code == 400  # replaced
    owner, _ = _join(new)
    me = owner.get("/api/auth/me").json()
    assert me["is_admin"] is True
    assert box.get("/manage/v1/health").json()["has_admin"] is True
    r = box.post("/manage/v1/first-admin")
    assert r.status_code == 409 and "already has an account" in r.json()["detail"]
    # The link's row has no creator; the invite list still reads.
    assert owner.get("/api/auth/invites").json() == []


def test_limits_are_set_read_and_replaced(db: Session, hosted: None) -> None:
    box = _box()
    out = box.get("/manage/v1/limits").json()
    assert out["attack_checks"] is False and out["apps"] is None  # hosted default
    r = box.put(
        "/manage/v1/limits",
        json={"apps": 5, "reports_per_day": 10, "team_size": 3, "retention_days": 90},
    )
    assert r.status_code == 200, r.text
    assert limits.get(db) == limits.Limits(
        apps=5, reports_per_day=10, team_size=3, retention_days=90
    )
    out = box.put("/manage/v1/limits", json={"attack_checks": True}).json()
    assert out["apps"] is None and out["attack_checks"] is True and out["limited"] is False
    assert out["usage"] == {"apps": 0, "reports_today": 0, "people": 0}
    for bad in ({"apps": 0}, {"retention_days": 60}, {"seats": 3}, {"apps": "many"}):
        assert box.put("/manage/v1/limits", json=bad).status_code == 422, bad
    assert limits.get(db) == limits.Limits(attack_checks=True)


def test_health_and_version(db: Session, hosted: None) -> None:
    box = _box()
    enqueue(db, "deliver_alert", {"alert_id": 1})
    db.commit()
    assert box.get("/manage/v1/health").json() == {
        "status": "ok",
        "suspended": False,
        "has_admin": False,
        "jobs_queued": 1,
        "jobs_running": 0,
    }
    out = box.get("/manage/v1/version").json()
    assert out["manage_api"] == 1 and out["version"]


def test_suspend_refuses_logins_and_every_other_request(db: Session, hosted: None) -> None:
    owner = _admin()
    box = _box()
    out = box.post("/manage/v1/suspend", json={"reason": "payment failed"}).json()
    assert out["suspended"] is True and out["reason"] == "payment failed" and out["at"]
    said = {"detail": "This SecFlash is suspended.", "suspended": True}
    r = owner.get("/api/auth/me")
    assert r.status_code == 503 and r.json() == said  # never the reason
    assert r.headers["X-SecFlash-Suspended"] == "1"  # the dashboard's cue for its one page
    r = client().post("/api/auth/login", json={"email": "owner@example.com", "password": PASSWORD})
    assert r.status_code == 503 and r.json() == said
    for path in ("/api/apps", "/api/auth/setup", "/api/limits", "/api/mcp"):
        assert owner.get(path).status_code == 503, path
    assert owner.post("/api/hooks/gatus", json={}).status_code == 503
    assert owner.get("/.well-known/oauth-authorization-server").status_code == 503
    assert owner.get("/api/health").status_code == 200  # the container's own health check
    health = box.get("/manage/v1/health").json()
    assert health["suspended"] is True
    out = box.post("/manage/v1/resume").json()
    assert out == {"suspended": False, "at": None, "reason": ""}
    assert owner.get("/api/auth/me").status_code == 200


def test_suspend_stops_reports_and_drops_what_was_queued(db: Session, hosted: None) -> None:
    owner = _admin()
    _box().put("/manage/v1/limits", json={"attack_checks": True})
    app = _shop_app(db, owner)
    running = create_scan(db, app, "headers")
    queued = create_scan(db, app, "tls")
    job = claim(db, "w1")  # a worker has the first report's job
    assert job is not None and job.scan_id == running.id
    enqueue(db, "deliver_alert", {"alert_id": 1})
    db.commit()
    assert _box().post("/manage/v1/suspend").status_code == 200
    db.expire_all()
    assert db.get(Scan, running.id).status == "cancelling"  # type: ignore[union-attr]
    assert db.get(Scan, queued.id).status == "cancelled"  # type: ignore[union-attr]
    left = list(db.scalars(select(Job).where(Job.status == "queued")))
    assert left == [] and claim(db, "w2") is None
    for trigger in ("manual", "schedule", "commit", "mcp", "deploy"):
        with pytest.raises(ScanRefused, match="This SecFlash is suspended"):
            create_scan(db, app, "headers", trigger=trigger)


def test_suspend_stops_timers_and_uptime(
    db: Session, hosted: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner = _admin()
    app = _shop_app(db, owner)
    app.last_scan_at = utcnow() - timedelta(days=30)
    db.add(Server(name="s", host="93.184.216.34", ssh_port=22))
    db.commit()
    config = tmp_path / "config.yaml"
    monkeypatch.setenv("GATUS_CONFIG_PATH", str(config))
    monkeypatch.setenv("HEARTBEAT_URL", "")
    get_settings.cache_clear()

    assert stands_still(db) is False
    sync_gatus_config(db)
    before = [e["name"] for e in json.loads(config.read_text())["endpoints"]]
    assert len(before) > 1  # the app, the server and Gatus's look at the api

    _box().post("/manage/v1/suspend")
    db.expire_all()
    assert stands_still(db) is True  # main and light worker loops stop here
    assert light.stands_still is stands_still
    assert [e["name"] for e in json.loads(config.read_text())["endpoints"]] == ["secflash-api"]
    assert queue_due_scans(db) == 0
    assert db.scalar(select(Scan.id)) is None

    _box().post("/manage/v1/resume")
    db.expire_all()
    assert stands_still(db) is False
    assert queue_due_scans(db) == 1


def test_suspension_survives_a_restart(db: Session, hosted: None) -> None:
    owner = _admin()
    _box().post("/manage/v1/suspend")
    # A restart: nothing in memory, a new connection, a new client.
    get_settings.cache_clear()
    get_engine().dispose()
    with get_sessionmaker()() as fresh:
        assert suspension.is_suspended(fresh) is True
        assert stands_still(fresh) is True
    again = client()
    assert again.get("/api/auth/setup").status_code == 503
    r = again.post("/api/auth/login", json={"email": "owner@example.com", "password": PASSWORD})
    assert r.status_code == 503
    assert owner.get("/api/auth/me").status_code == 503


def test_a_self_hosted_install_cant_be_suspended(db: Session, box_token: None) -> None:
    from app.services.settings import set_setting

    admin = client()
    setup_admin(admin)
    set_setting(db, suspension.KEY, '{"at": "", "reason": ""}', secret=False)  # a stray row
    db.commit()
    assert suspension.is_suspended(db) is False
    assert admin.get("/api/auth/me").status_code == 200
    assert stands_still(db) is False
