"""Tests for heartbeats end to end: the open ping address (a known and an unknown token get the same
answer, no CSRF header or session needed, the body is ignored, start and fail are recorded, the
per-address limit answers 429 for any token), the signed-in API (admins make, change, pause,
renew and remove; members read; the ping address is shown once and only its hash is kept; refused
values), and the missed-ping check (late is quiet, down alerts once, the grace counts, a failure
alerts at once, a ping after it says it came back, paused and never-pinged stay quiet, a kind
switched off sends nothing), and MCP's read-only listing (get_apps, get_app's uptime section).

Needs the test database. Uses: app.models, app.services.heartbeats, worker.jobs.heartbeats,
tests.helpers, tests.mcp_helpers. Used by: pytest.
"""

import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.main import app as api
from app.models import Alert, App, Event, Heartbeat, Project
from app.services import alerts as alerts_svc
from app.services import heartbeats as hb
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _rpc, _token
from worker.jobs.heartbeats import BACK, MISSED, check_heartbeats


def _project(db: Session, name: str = "Harbor") -> Project:
    p = Project(name=name)
    db.add(p)
    db.commit()
    return p


def _beat(db: Session, **kw: object) -> tuple[Heartbeat, str]:
    project = db.scalar(select(Project).limit(1)) or _project(db)
    fields: dict[str, object] = {
        "name": "Nightly backup",
        "project_id": project.id,
        "app_id": None,
        "server_id": None,
        "every_minutes": 60,
        "grace_minutes": 10,
        "paused": False,
    }
    fields.update(kw)
    h, token = hb.create(db, None, **fields)
    db.commit()
    return h, token


def _alerts(db: Session, kind: str) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == kind).order_by(Alert.id)))


@pytest.fixture(autouse=True)
def _fresh_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hb, "LIMIT", hb.PingLimit())


# --- the ping address ------------------------------------------------------------------------


def test_known_and_unknown_tokens_get_the_same_answer(db: Session) -> None:
    h, token = _beat(db)
    bare = TestClient(api)  # no session, no X-SecFlash header
    answers = [
        bare.get(f"/api/hb/{token}"),
        bare.post(f"/api/hb/{token}", content=b"x" * 5000),
        bare.get("/api/hb/hb_" + "A" * 32),
        bare.post("/api/hb/hb_" + "B" * 32),
        bare.get("/api/hb/short"),
        bare.get("/api/hb/hb_" + "C" * 32 + "/fail"),
    ]
    assert {(r.status_code, r.text, r.headers["content-type"]) for r in answers} == {
        (200, "OK\n", "text/plain; charset=utf-8")
    }
    db.refresh(h)
    assert h.pings == 2 and h.last_ping_at is not None


def test_start_and_fail_are_recorded_with_the_run_time(db: Session) -> None:
    h, token = _beat(db)
    bare = TestClient(api)
    assert bare.post(f"/api/hb/{token}/start").status_code == 200
    db.refresh(h)
    assert h.last_start_at is not None and h.last_ping_at is None
    assert bare.get(f"/api/hb/{token}").status_code == 200
    db.refresh(h)
    assert h.last_duration_s is not None and h.last_duration_s >= 0
    assert bare.get(f"/api/hb/{token}/fail").status_code == 200
    db.refresh(h)
    assert h.last_fail_at is not None
    assert hb.status(h, utcnow()).state == "down"


def test_too_many_pings_from_one_address_get_429_whatever_the_token(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, token = _beat(db)
    monkeypatch.setattr(hb, "LIMIT", hb.PingLimit(per_minute=2))
    bare = TestClient(api)
    assert bare.get("/api/hb/hb_" + "A" * 32).status_code == 200
    assert bare.get(f"/api/hb/{token}").status_code == 200
    assert bare.get(f"/api/hb/{token}").status_code == 429
    assert bare.get("/api/hb/hb_" + "A" * 32).status_code == 429


def test_the_rest_of_the_api_stays_behind_login(db: Session) -> None:
    assert TestClient(api).get("/api/heartbeats").status_code == 401


# --- the signed-in API -------------------------------------------------------------------------


def test_admin_makes_one_and_sees_the_address_once(db: Session) -> None:
    c = client()
    setup_admin(c)
    project = _project(db)
    shop = App(name="Shop", url="https://shop.example", host="shop.example", project_id=project.id)
    db.add(shop)
    db.commit()
    body = {
        "name": "  Nightly   backup ",
        "project_id": project.id,
        "app_id": shop.id,
        "every_minutes": 1440,
        "grace_minutes": 60,
    }
    r = c.post("/api/heartbeats", json=body)
    assert r.status_code == 201, r.text
    out = r.json()
    url = out["ping_url"]
    assert url.startswith(hb.base_url() + "/api/hb/hb_")
    token = url.rsplit("/", 1)[1]
    row = db.scalar(select(Heartbeat))
    assert row is not None and row.token_hash == hb.hash_token(token)
    assert out["heartbeat"]["name"] == "Nightly backup"
    assert out["heartbeat"]["app_name"] == "Shop" and out["heartbeat"]["state"] == "new"
    assert out["reachable"] is False  # the test install's address is localhost

    listed = c.get("/api/heartbeats", params={"project_id": project.id}).json()
    assert listed["ping_base"] == hb.base_url() + "/api/hb/"
    assert token not in str(listed)
    assert [h["name"] for h in listed["heartbeats"]] == ["Nightly backup"]
    assert (
        c.get("/api/heartbeats", params={"project_id": project.id + 99}).json()["heartbeats"] == []
    )
    kinds = set(db.scalars(select(Event.kind)))
    assert "heartbeat_added" in kinds


def test_change_pause_resume_renew_and_remove(db: Session) -> None:
    c = client()
    setup_admin(c)
    h, old = _beat(db)
    TestClient(api).get(f"/api/hb/{old}")
    body = {
        "name": "Queue worker",
        "project_id": h.project_id,
        "every_minutes": 5,
        "grace_minutes": 5,
        "paused": True,
    }
    r = c.put(f"/api/heartbeats/{h.id}", json=body)
    assert r.status_code == 200 and r.json()["state"] == "paused"
    r = c.put(f"/api/heartbeats/{h.id}", json={**body, "paused": False})
    assert r.json()["state"] == "new"  # resumed: waits for a new ping

    renewed = c.post(f"/api/heartbeats/{h.id}/address").json()["ping_url"]
    new = renewed.rsplit("/", 1)[1]
    assert new != old
    db.refresh(h)
    assert h.token_hash == hb.hash_token(new)

    assert c.delete(f"/api/heartbeats/{h.id}").status_code == 204
    assert c.delete(f"/api/heartbeats/{h.id}").status_code == 404
    kinds = set(db.scalars(select(Event.kind)))
    assert {"heartbeat_changed", "heartbeat_new_address", "heartbeat_deleted"} <= kinds


def test_members_read_but_dont_change(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    h, _ = _beat(db)
    assert member.get("/api/heartbeats").status_code == 200
    body = {"name": "x", "project_id": h.project_id, "every_minutes": 5, "grace_minutes": 5}
    assert member.post("/api/heartbeats", json=body).status_code == 403
    assert member.put(f"/api/heartbeats/{h.id}", json=body).status_code == 403
    assert member.post(f"/api/heartbeats/{h.id}/address").status_code == 403
    assert member.delete(f"/api/heartbeats/{h.id}").status_code == 403


def test_refused_values(db: Session) -> None:
    c = client()
    setup_admin(c)
    project, other = _project(db, "A"), _project(db, "B")
    elsewhere = App(name="X", url="https://x.example", host="x.example", project_id=other.id)
    db.add(elsewhere)
    db.commit()
    base = {"name": "Job", "project_id": project.id, "every_minutes": 5, "grace_minutes": 5}
    for change, status in (
        ({"every_minutes": 0}, 422),
        ({"every_minutes": 31 * 1440 + 1}, 422),
        ({"grace_minutes": 0}, 422),
        ({"name": "   "}, 422),
        ({"project_id": 9999}, 422),
        ({"app_id": elsewhere.id}, 422),
        ({"server_id": 9999}, 422),
    ):
        assert c.post("/api/heartbeats", json={**base, **change}).status_code == status, change
    assert db.scalar(select(Heartbeat)) is None


# --- the missed-ping check ---------------------------------------------------------------------


def test_late_is_quiet_down_alerts_once_and_a_ping_says_it_came_back(db: Session) -> None:
    h, token = _beat(db)
    now = utcnow()
    h.last_ping_at = now - timedelta(minutes=65)  # due 5 minutes ago, inside the 10 of grace
    db.commit()
    assert check_heartbeats(db, now) == 0

    assert check_heartbeats(db, now + timedelta(minutes=6)) == 1
    assert check_heartbeats(db, now + timedelta(minutes=7)) == 0  # told once
    (alert,) = _alerts(db, MISSED)
    assert alert.title == "Nightly backup: no ping on time"
    assert "every 1 hour, with 10 minutes of grace" in alert.message
    assert alert.severity == "critical" and alert.link == "/monitoring/heartbeats"

    TestClient(api).get(f"/api/hb/{token}")
    db.expire_all()
    assert check_heartbeats(db, utcnow()) == 1
    (back,) = _alerts(db, BACK)
    assert back.title == "Nightly backup: pinging again"
    db.refresh(h)
    assert h.down_since is None


def test_a_failure_alerts_at_once_and_repeats_fold_into_one(db: Session) -> None:
    h, _ = _beat(db)
    now = utcnow()
    h.last_ping_at = now - timedelta(minutes=1)
    h.last_fail_at = now
    db.commit()
    assert check_heartbeats(db, now) == 1
    # It recovers, then fails again the same day: the alert is counted on the first one.
    h.last_ping_at = now + timedelta(minutes=1)
    db.commit()
    check_heartbeats(db, now + timedelta(minutes=1))
    h.last_fail_at = now + timedelta(minutes=2)
    db.commit()
    check_heartbeats(db, now + timedelta(minutes=2))
    (alert,) = _alerts(db, MISSED)
    assert alert.title == "Nightly backup: reported a failure"
    assert alert.repeats == 2


def test_paused_and_never_pinged_stay_quiet(db: Session) -> None:
    now = utcnow()
    _beat(db, name="Never")
    paused, _ = _beat(db, name="Paused", paused=True)
    paused.last_ping_at = now - timedelta(days=3)
    db.commit()
    assert check_heartbeats(db, now) == 0
    assert _alerts(db, MISSED) == []


def test_an_unfinished_start_is_down_after_the_grace(db: Session) -> None:
    h, _ = _beat(db)
    now = utcnow()
    h.last_ping_at, h.last_start_at = now - timedelta(minutes=30), now - timedelta(minutes=11)
    db.commit()
    assert check_heartbeats(db, now) == 1
    assert _alerts(db, MISSED)[0].title == "Nightly backup: started but did not finish"


def test_a_kind_switched_off_sends_nothing_and_no_old_news_later(db: Session) -> None:
    h, _ = _beat(db)
    now = utcnow()
    h.last_ping_at = now - timedelta(hours=5)
    db.commit()
    alerts_svc.save_enabled_kinds(db, set(alerts_svc.ALL_KINDS) - {MISSED})
    db.commit()
    assert check_heartbeats(db, now) == 0
    alerts_svc.save_enabled_kinds(db, set(alerts_svc.ALL_KINDS))
    db.commit()
    assert check_heartbeats(db, now + timedelta(minutes=1)) == 0  # already marked down


def test_a_trashed_project_hides_its_heartbeats(db: Session) -> None:
    h, _ = _beat(db)
    h.last_ping_at = utcnow() - timedelta(days=1)
    project = db.get(Project, h.project_id)
    assert project is not None
    project.deleted_at = utcnow()
    db.commit()
    assert hb.visible(db) == []
    assert check_heartbeats(db) == 0
    assert hb.overview(db)["heartbeats"] == []


# --- MCP ---------------------------------------------------------------------------------------


def test_mcp_lists_heartbeats_read_only(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    shop = db.get(App, app_id)
    assert shop is not None
    h, ping = _beat(db, project_id=shop.project_id, app_id=app_id)
    ok, out = _call(mcp_http, token, "get_apps")
    assert ok
    (listed,) = out["heartbeats"]
    assert listed["name"] == "Nightly backup" and listed["state"] == "new"
    assert ping not in json.dumps(out) and "token_hash" not in listed
    ok, one = _call(mcp_http, token, "get_app", app_id=app_id, sections=["uptime"])
    assert ok and [b["id"] for b in one["heartbeats"]] == [h.id]
    tools = {t["name"] for t in _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]}
    assert not any("heartbeat" in t for t in tools)  # nothing makes or changes one over MCP
