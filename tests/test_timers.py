"""Tests for user-set timers: nothing changes until someone saves a value, a saved value is what the
queue obeys, Off stops the queue, the limits hold on the API, attack-style checks are never
schedulable, every change names the person, and Gatus never gets an interval it would refuse.

Uses: app.services.schedules, worker.jobs (cloud.run, server.health, threats.run, uptime),
worker.main, tests.helpers. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CloudCheck, Event, Job, Server, ThreatFeed
from app.services import schedules
from app.services.app_copy import copy_settings
from app.services.projects import default_project
from app.services.settings import set_setting
from core.checks import attack_kinds
from core.schedules import every_words
from tests.helpers import client, invite_user, setup_admin
from worker.jobs.cloud import PROVIDERS
from worker.jobs.cloud.run import queue_due_cloud_checks
from worker.jobs.server import health as health_job
from worker.jobs.server import hostaudit
from worker.jobs.threats import run as threats
from worker.jobs.uptime import build_config
from worker.main import commit_poll_due


def _jobs(db: Session, kind: str) -> list[Job]:
    return list(db.scalars(select(Job).where(Job.kind == kind)))


def _local(db: Session, read_minutes_ago: int) -> Server:
    box = Server(name="me", host="me.example", is_local=True)
    box.health_at = utcnow() - timedelta(minutes=read_minutes_ago)
    db.add(box)
    db.commit()
    return box


def _app(db: Session, host: str = "shop.example", **fields: Any) -> App:
    app = App(
        project_id=default_project(db).id, name=host, url=f"https://{host}", host=host, **fields
    )
    db.add(app)
    db.commit()
    return app


def _check(board: dict[str, Any], key: str) -> dict[str, Any]:
    return next(c for c in board["checks"] if c["key"] == key)


def _admin() -> Any:
    c = client()
    setup_admin(c)
    return c


@pytest.mark.parametrize(
    ("minutes", "words"),
    [
        (0, "off"),
        (1, "every minute"),
        (5, "every 5 minutes"),
        (90, "every 90 minutes"),
        (60, "every hour"),
        (180, "every 3 hours"),
        (1440, "every day"),
        (10080, "every 7 days"),
    ],
)
def test_minutes_in_words(minutes: int, words: str) -> None:
    assert every_words(minutes) == words


# --- the defaults are today's timings ------------------------------------------------------------


def test_nothing_saved_means_todays_timings(db: Session) -> None:
    assert schedules.every(db, schedules.HEALTH) == timedelta(minutes=1)
    assert schedules.every(db, schedules.THREATS) == timedelta(hours=1)
    assert schedules.every(db, schedules.COMMIT_POLL) == timedelta(minutes=10)
    for provider in PROVIDERS:
        assert schedules.every(db, schedules.cloud_key(provider)) == timedelta(hours=24)


def test_a_broken_saved_value_falls_back_to_the_default(db: Session) -> None:
    set_setting(db, schedules.TIMERS[schedules.HEALTH].setting, "soon")
    assert schedules.minutes(db, schedules.HEALTH) == 1
    set_setting(db, schedules.TIMERS[schedules.HEALTH].setting, "0")  # health has no Off
    assert schedules.minutes(db, schedules.HEALTH) == 1
    set_setting(db, schedules.TIMERS[schedules.COMMIT_POLL].setting, "1")  # under the minimum
    assert schedules.minutes(db, schedules.COMMIT_POLL) == 10


def test_the_default_queue_still_runs_on_time(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    _local(db, read_minutes_ago=6)
    health_job.queue_due_health(db)
    assert len(_jobs(db, health_job.KIND)) == 1
    assert commit_poll_due(db, 599) is False
    assert commit_poll_due(db, 601) is True


# --- a saved interval is what the queue obeys ----------------------------------------------------


def test_saved_health_interval_is_honoured(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    box = _local(db, read_minutes_ago=6)
    schedules.save(db, schedules.HEALTH, 15)
    db.commit()
    health_job.queue_due_health(db)
    assert _jobs(db, health_job.KIND) == []
    box.health_at = utcnow() - timedelta(minutes=16)
    db.commit()
    health_job.queue_due_health(db)
    assert len(_jobs(db, health_job.KIND)) == 1


def test_saved_threat_interval_is_honoured_and_off_stops_it(db: Session) -> None:
    now = utcnow()
    db.add(ThreatFeed(name="sync", checked_at=now - timedelta(minutes=90)))
    db.commit()
    schedules.save(db, schedules.THREATS, 180)
    db.commit()
    threats.queue_due_threat_sync(db, now=now)
    assert _jobs(db, threats.KIND) == []
    threats.queue_due_threat_sync(db, now=now + timedelta(minutes=91))
    assert len(_jobs(db, threats.KIND)) == 1


def test_threats_off_stops_it_even_when_a_feed_is_behind(db: Session) -> None:
    db.add(ThreatFeed(name="osv:npm", behind=True))
    schedules.save(db, schedules.THREATS, 0)
    db.commit()
    threats.queue_due_threat_sync(db)
    assert _jobs(db, threats.KIND) == []


def test_cloud_interval_is_per_provider_and_off_stops_one(db: Session) -> None:
    set_setting(db, "hetzner_token", "t")
    set_setting(db, "vercel_token", "t")
    for provider in ("hetzner", "vercel"):
        db.add(
            CloudCheck(provider=provider, status="done", checked_at=utcnow() - timedelta(hours=7))
        )
    schedules.save(db, schedules.cloud_key("hetzner"), 360)
    schedules.save(db, schedules.cloud_key("vercel"), 0)
    db.commit()
    queue_due_cloud_checks(db)
    assert [j.payload["provider"] for j in _jobs(db, "cloud_check")] == ["hetzner"]


def test_commit_poll_follows_the_saved_interval_and_off(db: Session) -> None:
    schedules.save(db, schedules.COMMIT_POLL, 60)
    assert commit_poll_due(db, 3599) is False
    assert commit_poll_due(db, 3601) is True
    schedules.save(db, schedules.COMMIT_POLL, 0)
    assert commit_poll_due(db, 10**9) is False


# --- Gatus ---------------------------------------------------------------------------------------


def test_gatus_uses_the_saved_uptime_timing(db: Session) -> None:
    app = _app(db, uptime_minutes=15)
    server = Server(name="other", host="other.example", uptime_minutes=10)
    db.add(server)
    db.commit()
    cfg = build_config([app], servers=[server], check_dns=False)
    eps = {e["name"]: e for e in cfg["endpoints"]}
    assert eps[f"app-{app.id}"]["interval"] == "15m"
    assert eps[f"server-{server.id}"]["interval"] == "10m"


def test_a_domain_may_run_every_minute_now_expiry_has_its_own_endpoint(db: Session) -> None:
    app = _app(db, uptime_minutes=1)
    cfg = build_config([app], check_dns=False)
    eps = {e["name"]: e for e in cfg["endpoints"]}
    assert eps[f"app-{app.id}"]["interval"] == "1m"
    # What Gatus refuses under 5 minutes: an interval that short on an endpoint reading WHOIS.
    reads_whois = [e for e in cfg["endpoints"] if "[DOMAIN_EXPIRATION]" in str(e["conditions"])]
    assert [e["interval"] for e in reads_whois] == ["1h"]


def test_a_timing_saved_before_the_upgrade_still_applies(db: Session) -> None:
    app = _app(db, uptime_minutes=5)
    eps = {e["name"]: e for e in build_config([app], check_dns=False)["endpoints"]}
    assert eps[f"app-{app.id}"]["interval"] == "5m"


def test_a_copy_keeps_the_uptime_timing_but_a_preview_doesnt(db: Session) -> None:
    src = _app(db, uptime_minutes=15)
    copied, preview = _app(db, "copy.example"), _app(db, "preview.example")
    copy_settings(db, src, copied, full=True)
    copy_settings(db, src, preview, full=True, preview=True)
    assert copied.uptime_minutes == 15
    assert preview.uptime_minutes is None


# --- the API -------------------------------------------------------------------------------------


def test_board_lists_everything_with_the_defaults(db: Session) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    r = c.get("/api/schedules")
    assert r.status_code == 200
    board = r.json()
    assert {x["key"] for x in board["checks"]} == set(schedules.TIMERS)
    health = _check(board, schedules.HEALTH)
    assert health["minutes"] == 1 and health["every"] == "every minute"
    assert health["min_minutes"] == 1 and health["can_turn_off"] is False
    assert _check(board, schedules.THREATS)["every"] == "every hour"
    assert _check(board, schedules.cloud_key("hetzner"))["every"] == "every day"
    assert _check(board, schedules.COMMIT_POLL)["every"] == "every 10 minutes"
    row = next(u for u in board["uptime"] if u["id"] == app_id)
    assert row["kind"] == "app" and row["every"] == "every minute"
    assert row["min_minutes"] == 0 and row["default_minutes"] == 1
    assert "floor_note" not in row
    assert [o["minutes"] for o in row["options"]] == [0, 1, 2, 5, 10, 15, 30]
    assert row["options"][0]["label"] == "every 30 seconds"
    report = next(u for u in board["reports"] if u["id"] == app_id)
    assert report["every"] == "weekly" and report["href"] == f"/apps/{app_id}/settings"
    assert board["digest"]["href"] == "/settings/notifications"
    assert "uiet hours" in board["quiet_hours"]


def test_a_member_reads_the_board_but_changes_nothing(db: Session) -> None:
    admin = _admin()
    member, _ = invite_user(admin)
    app_id = admin.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    assert member.get("/api/schedules").status_code == 200
    assert member.put("/api/schedules/health", json={"minutes": 15}).status_code == 403
    r = member.put(f"/api/schedules/uptime/apps/{app_id}", json={"minutes": 15})
    assert r.status_code == 403
    assert schedules.minutes(db, schedules.HEALTH) == 1


def test_a_change_saves_and_logs_the_person(db: Session) -> None:
    c = _admin()
    me = c.get("/api/auth/me").json()
    r = c.put("/api/schedules/health", json={"minutes": 15})
    assert r.status_code == 200
    assert _check(r.json(), schedules.HEALTH)["every"] == "every 15 minutes"
    events = list(db.scalars(select(Event).where(Event.kind == "settings_changed")))
    assert len(events) == 1
    assert "Machine health" in events[0].message and "every 15 minutes" in events[0].message
    assert events[0].user_id == me["id"]


def test_saving_the_same_value_logs_nothing(db: Session) -> None:
    c = _admin()
    assert c.put("/api/schedules/health", json={"minutes": 1}).status_code == 200
    assert db.scalar(select(Event).where(Event.kind == "settings_changed")) is None


def test_null_goes_back_to_the_default(db: Session) -> None:
    c = _admin()
    c.put("/api/schedules/threats", json={"minutes": 30})
    r = c.put("/api/schedules/threats", json={"minutes": None})
    assert _check(r.json(), schedules.THREATS)["minutes"] == 60


@pytest.mark.parametrize(
    ("key", "minutes"),
    [
        ("health", 0),  # no Off: it's all that warns about the box running out of disk
        ("health", 61),
        ("threats", 14),
        ("threats", 1441),
        ("commit_poll", 4),
        ("commit_poll", 1441),
        ("cloud_hetzner", 59),
        ("cloud_hetzner", 10081),
    ],
)
def test_limits_are_refused(db: Session, key: str, minutes: int) -> None:
    c = _admin()
    r = c.put(f"/api/schedules/{key}", json={"minutes": minutes})
    assert r.status_code == 400, r.text
    assert schedules.minutes(db, key) == schedules.TIMERS[key].default


def test_the_minimums_and_off_are_accepted(db: Session) -> None:
    c = _admin()
    for key, low in (("health", 1), ("threats", 15), ("commit_poll", 5), ("cloud_vercel", 60)):
        assert c.put(f"/api/schedules/{key}", json={"minutes": low}).status_code == 200
    for key in ("threats", "commit_poll", "cloud_vercel"):
        r = c.put(f"/api/schedules/{key}", json={"minutes": 0})
        row = _check(r.json(), key)
        assert row["every"] == "off" and row["next_at"] is None
        assert "Nothing" in row["off_note"]


def test_a_negative_or_missing_value_is_refused(db: Session) -> None:
    c = _admin()
    assert c.put("/api/schedules/threats", json={"minutes": -1}).status_code == 422
    assert c.put("/api/schedules/threats", json={}).status_code == 422


def test_an_unknown_timer_is_a_404(db: Session) -> None:
    c = _admin()
    assert c.put("/api/schedules/nope", json={"minutes": 60}).status_code == 404


def test_attack_style_checks_are_never_schedulable(db: Session) -> None:
    c = _admin()
    assert {"zap_full", "load_test"} <= attack_kinds()
    for kind in attack_kinds():
        for minutes in (60, 0, None):
            r = c.put(f"/api/schedules/{kind}", json={"minutes": minutes})
            assert r.status_code == 409, kind
            assert "manual only" in r.json()["detail"].lower()
    board = c.get("/api/schedules").json()
    assert {m["kind"] for m in board["manual"]} == attack_kinds()
    assert all("options" not in m for m in board["manual"])
    assert not attack_kinds() & set(schedules.TIMERS)
    assert db.scalar(select(Event).where(Event.kind == "settings_changed")) is None


def test_uptime_on_a_domain_keeps_to_the_limits(db: Session) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    assert c.put(f"/api/schedules/uptime/apps/{app_id}", json={"minutes": 1}).status_code == 200
    assert c.put(f"/api/schedules/uptime/apps/{app_id}", json={"minutes": 31}).status_code == 400
    r = c.put(f"/api/schedules/uptime/apps/{app_id}", json={"minutes": 0})  # 0: every 30 seconds
    assert r.status_code == 200
    assert next(u for u in r.json()["uptime"] if u["id"] == app_id)["every"] == "every 30 seconds"
    r = c.put(f"/api/schedules/uptime/apps/{app_id}", json={"minutes": 10})
    assert r.status_code == 200
    row = next(u for u in r.json()["uptime"] if u["id"] == app_id)
    assert row["every"] == "every 10 minutes"
    assert c.get(f"/api/apps/{app_id}").json()["uptime_minutes"] == 10
    event = db.scalar(select(Event).where(Event.kind == "settings_changed"))
    assert event is not None and event.app_id == app_id and event.user_id is not None


def test_uptime_by_ip_and_servers_may_run_every_minute(db: Session) -> None:
    c = _admin()
    app = _app(db, "203.0.113.7")
    server = Server(name="other", host="other.example")
    db.add(server)
    db.commit()
    assert c.put(f"/api/schedules/uptime/apps/{app.id}", json={"minutes": 1}).status_code == 200
    r = c.put(f"/api/schedules/uptime/servers/{server.id}", json={"minutes": 2})
    assert r.status_code == 200
    row = next(u for u in r.json()["uptime"] if u["kind"] == "server")
    assert row["every"] == "every 2 minutes"


def test_uptime_refuses_previews_and_the_local_box(db: Session) -> None:
    c = _admin()
    parent = _app(db)
    preview = _app(db, "pr-1.shop.example", parent_id=parent.id)
    local = _local(db, read_minutes_ago=1)
    r = c.put(f"/api/schedules/uptime/apps/{preview.id}", json={"minutes": 10})
    assert r.status_code == 400
    r = c.put(f"/api/schedules/uptime/servers/{local.id}", json={"minutes": 10})
    assert r.status_code == 400
    assert c.put("/api/schedules/uptime/apps/99999", json={"minutes": 10}).status_code == 404
    assert c.put("/api/schedules/uptime/servers/99999", json={"minutes": 10}).status_code == 404
    rows = c.get("/api/schedules").json()["uptime"]
    assert [r["id"] for r in rows if r["kind"] == "app"] == [parent.id]
    assert [r for r in rows if r["kind"] == "server"] == []


def test_next_run_follows_the_last_run(db: Session) -> None:
    c = _admin()
    db.add(ThreatFeed(name="sync", checked_at=utcnow() - timedelta(minutes=20)))
    db.commit()
    row = _check(c.get("/api/schedules").json(), schedules.THREATS)
    assert row["last_at"] is not None and row["next_at"] > row["last_at"]


def test_the_commit_check_remembers_when_it_ran(db: Session) -> None:
    c = _admin()
    assert _check(c.get("/api/schedules").json(), schedules.COMMIT_POLL)["last_at"] is None
    set_setting(db, "github_token", "t")
    schedules.note_commit_poll(db)
    db.commit()
    row = _check(c.get("/api/schedules").json(), schedules.COMMIT_POLL)
    assert row["last_at"] is not None and row["next_at"] > row["last_at"] and row["note"] == ""


def test_the_threat_summary_says_when_matching_is_off(db: Session) -> None:
    c = _admin()
    assert c.get("/api/threats/summary").json()["sync_off"] is False
    c.put("/api/schedules/threats", json={"minutes": 0})
    assert c.get("/api/threats/summary").json()["sync_off"] is True


def test_an_app_with_no_website_is_left_out_of_the_uptime_list(db: Session) -> None:
    """A repo-only app or an uploaded zip has no address: the board must still load."""
    c = _admin()
    zip_app = App(project_id=default_project(db).id, name="Uploaded zip", url=None, host=None)
    db.add(zip_app)
    db.commit()
    r = c.get("/api/schedules")
    assert r.status_code == 200
    assert zip_app.id not in {u["id"] for u in r.json()["uptime"] if u["kind"] == "app"}
