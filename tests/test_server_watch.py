"""Tests for the updates and backup watch end to end: the job is queued on its timer for the local
box only, saves what it saw, alerts once when a problem starts and not on every look, refreshes
the two protection rows, and waits for quiet hours like any other alert. Also the Server page's
API (the watch, the backup alert hours, the restore-test record), the Schedules row, MCP's read,
and Diun's newer-image notices: good and bad token, one alert per image per version.

Needs the test database. Uses: worker.jobs.server (watch, hostaudit), app.services (alerts,
alert_topics, newer_images, schedules, server_watch), app.mcptools.servers, tests.helpers.
Used by: pytest.
"""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.mcptools.servers import _posture
from app.models import Alert, Event, Job, Server, ServerProtection
from app.services import alert_topics, newer_images, schedules, server_watch
from app.services.alerts import ALL_KINDS, DEFAULT_OFF, urgent
from app.services.schedule_board import board
from core.config import get_settings
from core.protections import BY_ID
from tests.helpers import client, invite_user, setup_admin
from worker.jobs.server import hostaudit
from worker.jobs.server import watch as watch_job
from worker.light import LIGHT_KINDS
from worker.main import run_one

ROOT = Path(__file__).resolve().parent.parent
AUTO_ON = {
    "installed": True,
    "periodic": {"Unattended-Upgrade": "1"},
    "timer_enabled": True,
}
AUTO_OFF = {**AUTO_ON, "periodic": {"Unattended-Upgrade": "0"}}
IMAGES_YML = (
    "# Images Diun watches\n"
    "- name: docker.io/library/postgres:16.15-alpine\n"
    "  watch_repo: true\n"
    "- name: docker.io/library/debian:bookworm-slim\n"
    "- name: docker.io/crazymax/diun:4.33.1\n"
)


def _facts(**over: Any) -> dict[str, Any]:
    now = utcnow()
    facts: dict[str, Any] = {
        "unattended": AUTO_ON,
        "backup": {"last_ok": (now - timedelta(hours=5)).isoformat(), "timer_enabled": True},
        "pending": {"readable": True, "source": "lists", "count": 0, "packages": [], "held": 0},
        "last_run": {"upgrade_ok_at": (now - timedelta(hours=6)).isoformat(), "log": {}},
        "reboot": {"running": "6.8.0-45", "newest": "6.8.0-45", "reboot_needed": False},
    }
    return {**facts, **over}


def _local(db: Session) -> Server:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    return server


def _look(db: Session, monkeypatch: pytest.MonkeyPatch, facts: dict[str, Any]) -> None:
    """One look of the watch, as if its timer came due."""
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_updates", lambda: facts)
    row = server_watch.row(db, _box(db).id, server_watch.WATCH_ROW)
    if row is not None:
        row.verified_at = utcnow() - timedelta(days=1)
        db.commit()
    watch_job.queue_due_server_watch(db)
    while run_one(db, kinds=[watch_job.KIND]):
        pass
    db.expire_all()


def _box(db: Session) -> Server:
    box = db.scalar(select(Server).where(Server.is_local.is_(True)))
    assert box is not None
    return box


def _alerts(db: Session, kind: str) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == kind).order_by(Alert.id)))


def _state(db: Session) -> dict[str, Any]:
    row = server_watch.row(db, _box(db).id, server_watch.WATCH_ROW)
    assert row is not None
    return dict(row.evidence)


def test_the_new_kinds_are_on_by_default_and_never_urgent() -> None:
    for kind in ("server_updates", "backup_stale", "image_update"):
        assert kind in ALL_KINDS and kind not in DEFAULT_OFF
        assert not urgent(kind, "critical")  # they wait for quiet hours like any other alert
    assert watch_job.KIND in LIGHT_KINDS


def test_the_watch_is_queued_on_its_timer_for_the_local_box_only(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_updates", lambda: _facts())
    local = _local(db)
    db.add(Server(name="r", host="r.example"))
    db.commit()
    watch_job.queue_due_server_watch(db)
    watch_job.queue_due_server_watch(db)  # not twice while one waits
    rows = list(db.scalars(select(Job).where(Job.kind == watch_job.KIND)))
    assert [j.payload["server_id"] for j in rows] == [local.id]
    while run_one(db):
        pass
    watch_job.queue_due_server_watch(db)  # just looked: not due for six hours
    assert db.scalar(select(Job).where(Job.status == "queued")) is None
    row = server_watch.row(db, local.id, server_watch.WATCH_ROW)
    assert row is not None
    row.verified_at = utcnow() - timedelta(hours=7)
    db.commit()
    watch_job.queue_due_server_watch(db)
    assert db.scalar(select(Job).where(Job.status == "queued")) is not None


def test_the_watch_can_be_turned_off_and_needs_host_audit(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _local(db)
    monkeypatch.setattr(hostaudit, "configured", lambda: False)
    watch_job.queue_due_server_watch(db)
    assert db.scalar(select(Job).where(Job.kind == watch_job.KIND)) is None
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    schedules.save(db, schedules.SERVER_WATCH, 0)
    db.commit()
    watch_job.queue_due_server_watch(db)
    assert db.scalar(select(Job).where(Job.kind == watch_job.KIND)) is None
    timer = schedules.TIMERS[schedules.SERVER_WATCH]
    assert timer.default == 360 and timer.can_turn_off


def test_updates_turned_off_alert_once_not_on_every_look(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _local(db)
    _look(db, monkeypatch, _facts())
    assert _alerts(db, "server_updates") == []
    assert _state(db)["auto"]["status"] == "on"
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF))
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF))
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF))
    found = _alerts(db, "server_updates")
    assert len(found) == 1 and found[0].repeats in (None, 1)
    assert found[0].title == "box: automatic security updates were turned off"
    assert found[0].severity == "critical"
    # Back on and off again is a new start, so it alerts again.
    _look(db, monkeypatch, _facts())
    old = found[0]
    old.at = utcnow() - timedelta(days=2)  # outside the window that folds repeats
    db.commit()
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF))
    assert len(_alerts(db, "server_updates")) == 2


def test_a_box_that_never_had_them_on_gets_the_row_and_no_alert(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _local(db)
    none = {"last_ok": None, "timer_enabled": False}
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF, backup=none))
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF, backup=none))
    assert list(db.scalars(select(Alert))) == []
    rows = {
        r.protection_id: r
        for r in db.scalars(select(ServerProtection).where(ServerProtection.server_id == box.id))
    }
    assert rows["auto_patches"].status == "off" and rows["auto_patches"].verified_at
    assert rows["backups"].status == "off"
    c = client()
    setup_admin(c)
    body = c.get(f"/api/servers/{box.id}/watch").json()
    assert body["backup"]["known"] is False and body["backup"]["last_ok"] is None
    assert body["restore_test"] is None


def test_stale_runs_waiting_updates_and_reboot_each_alert_once(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _local(db)
    now = utcnow()
    rows = [{"name": "openssl", "installed": "1", "candidate": "2"}]
    facts = _facts(
        last_run={"upgrade_ok_at": (now - timedelta(days=5)).isoformat(), "log": {}},
        pending={"readable": True, "source": "lists", "count": 1, "packages": rows, "held": 0},
        reboot={
            "running": "6.8.0-45",
            "newest": "6.8.0-48",
            "reboot_needed": True,
            "newest_since": (now - timedelta(days=9)).isoformat(),
        },
    )
    _look(db, monkeypatch, facts)
    titles = [a.title for a in _alerts(db, "server_updates")]
    assert titles == [
        "box: automatic updates have not run for 5 days",
        "box: a reboot has been waiting for 9 days",
    ]
    assert {a.severity for a in _alerts(db, "server_updates")} == {"medium"}
    # The update was first seen waiting just now: seven days later it alerts, once.
    row = server_watch.row(db, box.id, server_watch.WATCH_ROW)
    assert row is not None
    state = dict(row.evidence)
    seen = (now - timedelta(days=8)).isoformat()
    state["pending"] = {**state["pending"], "waiting": {"openssl": seen}}
    row.evidence = state
    db.commit()
    _look(db, monkeypatch, facts)
    _look(db, monkeypatch, facts)
    titles = [a.title for a in _alerts(db, "server_updates")]
    assert len(titles) == 3
    assert titles[2] == "box: 1 security update waiting, the oldest for 8 days"
    c = client()
    setup_admin(c)
    updates = c.get(f"/api/servers/{box.id}/watch").json()["updates"]
    assert updates["waiting"] == 1 and updates["packages"] == ["openssl"]
    assert updates["waiting_too_long"] and updates["reboot_too_long"] and updates["last_run_stale"]


def test_a_switched_off_topic_stays_quiet(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _local(db)
    on = alert_topics.topics_on(db)
    assert {"updates_off", "updates_stale", "updates_waiting", "reboot_waiting"} <= on
    assert {"backup_stale", "image_update"} <= on
    alert_topics.save(db, on - {"updates_off"}, {})
    db.commit()
    _look(db, monkeypatch, _facts())
    _look(db, monkeypatch, _facts(unattended=AUTO_OFF))
    assert _alerts(db, "server_updates") == []
    assert _state(db)["alerted"] == ["updates_off"]


def test_backup_age_alerts_once_and_follows_the_setting(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _local(db)
    c = client()
    setup_admin(c)
    old = {"last_ok": (utcnow() - timedelta(hours=40)).isoformat(), "timer_enabled": True}
    assert server_watch.backup_hours(db) == 36
    _look(db, monkeypatch, _facts(backup=old))
    _look(db, monkeypatch, _facts(backup=old))
    found = _alerts(db, "backup_stale")
    assert [a.title for a in found] == ["box: the last good backup is 40 hours old"]
    body = c.get(f"/api/servers/{box.id}/watch").json()
    assert body["backup"]["old"] is True and body["backup"]["alert_hours"] == 36
    assert [o["hours"] for o in body["backup"]["choices"]] == [24, 36, 48, 72, 168, 0]
    # 48 hours: 40 is fine again, and the backups row follows.
    r = c.put(f"/api/servers/{box.id}/watch/backup-alert", json={"hours": 48})
    assert r.status_code == 200 and r.json()["backup"]["alert_hours"] == 48
    _look(db, monkeypatch, _facts(backup=old))
    assert _state(db)["alerted"] == []
    row = server_watch.row(db, box.id, "backups")
    assert row is not None and row.status == "on"
    assert c.put(f"/api/servers/{box.id}/watch/backup-alert", json={"hours": 30}).status_code == 422
    assert c.put(f"/api/servers/{box.id}/watch/backup-alert", json={"hours": 0}).status_code == 200
    assert server_watch.backup_hours(db) == 0
    member, _ = invite_user(c)
    r = member.put(f"/api/servers/{box.id}/watch/backup-alert", json={"hours": 24})
    assert r.status_code == 403


def test_a_backup_stamp_that_vanished_alerts(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _local(db)
    _look(db, monkeypatch, _facts())
    gone = {"last_ok": None, "timer_enabled": True}
    _look(db, monkeypatch, _facts(backup=gone))
    _look(db, monkeypatch, _facts(backup=gone))
    found = _alerts(db, "backup_stale")
    assert [a.title for a in found] == ["box: the record of the last good backup is gone"]


def test_host_audit_not_answering_keeps_the_last_state(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _local(db)
    _look(db, monkeypatch, _facts())

    def down() -> dict[str, Any]:
        raise hostaudit.HostAuditError("could not reach host-audit: ConnectError")

    monkeypatch.setattr(hostaudit, "run_updates", down)
    row = server_watch.row(db, box.id, server_watch.WATCH_ROW)
    assert row is not None
    row.verified_at = utcnow() - timedelta(days=1)
    db.commit()
    watch_job.queue_due_server_watch(db)
    while run_one(db):
        pass
    db.expire_all()
    state = _state(db)
    assert "could not reach host-audit" in state["error"]
    assert state["auto"]["status"] == "on"
    assert list(db.scalars(select(Alert))) == []


def test_other_servers_have_no_watch(db: Session) -> None:
    c = client()
    setup_admin(c)
    remote = Server(name="r", host="r.example")
    db.add(remote)
    db.commit()
    assert c.get(f"/api/servers/{remote.id}/watch").json() is None
    assert c.post(f"/api/servers/{remote.id}/watch/restore-test").status_code == 422
    assert _posture(db, remote)["watch"] is None


def test_the_restore_test_is_recorded_with_the_date_and_the_users_id(db: Session) -> None:
    box = _local(db)
    c = client()
    setup_admin(c)
    assert c.get(f"/api/servers/{box.id}/watch").json()["restore_test"] is None
    r = c.post(f"/api/servers/{box.id}/watch/restore-test")
    assert r.status_code == 200
    test = r.json()["restore_test"]
    assert test["at"] and isinstance(test["user_id"], int)
    row = server_watch.row(db, box.id, server_watch.RESTORE_ROW)
    assert row is not None and set(row.evidence) == {"at", "user_id"}  # an ID, never an email
    event = db.scalar(select(Event).where(Event.kind == "restore_test_recorded"))
    assert event is not None and event.user_id == test["user_id"]
    # The steps are exact commands that only read: a scratch folder, never the live database.
    steps = BY_ID["backups"].test_steps
    assert len(steps) == 3
    assert "restic restore latest" in steps[0].cmd and "--target /var/tmp/" in steps[0].cmd
    assert "pg_restore --list" in steps[1].cmd
    assert not any("--clean" in s.cmd or "compose stop" in s.cmd for s in steps)
    listed = c.get(f"/api/servers/{box.id}/protections").json()
    by_id = {p["id"]: p for p in listed}
    assert len(by_id["backups"]["test_steps"]) == 3 and by_id["diun"]["test_steps"] == []


def test_the_schedules_page_lists_the_watch(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _local(db)
    rows = {r["key"]: r for r in board(db)["checks"]}
    row = rows[schedules.SERVER_WATCH]
    assert row["label"] == "Updates and backup watch" and row["minutes"] == 360
    assert row["can_turn_off"] and row["last_at"] is None and row["note"]
    _look(db, monkeypatch, _facts())
    row = {r["key"]: r for r in board(db)["checks"]}[schedules.SERVER_WATCH]
    assert row["last_at"] is not None and row["next_at"] is not None and row["note"] == ""


def test_mcp_reads_the_watch(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    box = _local(db)
    _look(db, monkeypatch, _facts())
    watch = _posture(db, box)["watch"]
    assert watch["updates"]["auto"] == "on" and watch["updates"]["waiting"] == 0
    assert isinstance(watch["backup"]["last_ok"], str) and "choices" not in watch["backup"]
    assert watch["images"] == [] and watch["restore_test"] is None


@pytest.fixture
def diun(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[dict[str, str]]:
    listed = tmp_path / "images.yml"
    listed.write_text(IMAGES_YML)
    monkeypatch.setenv("DIUN_WEBHOOK_TOKEN", "diun-tok")
    monkeypatch.setenv("DIUN_IMAGES_PATH", str(listed))
    get_settings.cache_clear()
    yield {"Authorization": "Bearer diun-tok"}
    get_settings.cache_clear()


def _notice(image: str, status: str = "new", digest: str = "sha256:aaa") -> dict[str, Any]:
    return {
        "diun_version": "4.33.1",
        "hostname": "box",
        "status": status,
        "provider": "file",
        "image": image,
        "hub_link": "",
        "mime_type": "application/vnd.oci.image.index.v1+json",
        "digest": digest,
        "created": "2026-11-16T12:23:56Z",
        "platform": "linux/amd64",
    }


def test_diuns_door_wants_its_token(db: Session, diun: dict[str, str]) -> None:
    _local(db)
    c = client()
    notice = _notice("docker.io/library/postgres:16.16-alpine")
    assert c.post("/internal/hooks/diun", json=notice).status_code == 401
    bad = {"Authorization": "Bearer nope"}
    assert c.post("/internal/hooks/diun", json=notice, headers=bad).status_code == 401
    assert c.post("/internal/hooks/diun", json=notice, headers=diun).status_code == 204
    assert c.post("/internal/hooks/diun", content=b"not json", headers=diun).status_code == 422
    assert c.post("/internal/hooks/diun", json=["x"], headers=diun).status_code == 422
    # Not under /api: Caddy never passes it on, and nothing else answers there.
    assert c.post("/api/internal/hooks/diun", json=notice, headers=diun).status_code == 404
    assert c.post("/api/hooks/diun", json=notice, headers=diun).status_code in (404, 405)


def test_diuns_door_is_shut_without_a_token(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _local(db)
    monkeypatch.delenv("DIUN_WEBHOOK_TOKEN", raising=False)
    get_settings.cache_clear()
    c = client()
    notice = _notice("docker.io/library/postgres:16.16-alpine")
    r = c.post("/internal/hooks/diun", json=notice, headers={"Authorization": "Bearer "})
    assert r.status_code == 401
    assert list(db.scalars(select(Alert))) == []
    get_settings.cache_clear()


def test_one_alert_per_image_per_new_version(db: Session, diun: dict[str, str]) -> None:
    box = _local(db)
    c = client()
    setup_admin(c)

    def post(image: str, **kw: str) -> None:
        r = c.post("/internal/hooks/diun", json=_notice(image, **kw), headers=diun)
        assert r.status_code == 204

    post("docker.io/library/postgres:16.16-alpine")
    post("docker.io/library/postgres:16.16-alpine")  # Diun said it twice: one alert
    post("docker.io/library/postgres:16.14-alpine")  # older than the pin: nothing
    post("docker.io/library/postgres:16.15-alpine")  # the pin itself: nothing
    post("docker.io/library/postgres:16.15-alpine", status="update")  # the pin, built again
    post("docker.io/library/postgres:16.17-alpine", status="unchange")  # not a notice
    db.expire_all()
    found = _alerts(db, "image_update")
    assert [a.title for a in found] == [
        "Newer image: postgres 16.16-alpine",
        "New build of postgres:16.15-alpine",
    ]
    assert {a.severity for a in found} == {"info"}
    assert "SecFlash runs 16.15-alpine" in found[0].message
    post("docker.io/library/postgres:16.17-alpine")
    post("docker.io/crazymax/diun:4.34.0")
    post("docker.io/library/debian:bookworm-slim", status="update", digest="sha256:bbb")
    post("docker.io/library/debian:bookworm-slim", status="update", digest="sha256:bbb")
    post("docker.io/library/debian:bookworm-slim", status="update", digest="sha256:ccc")
    db.expire_all()
    found = _alerts(db, "image_update")
    assert [a.title for a in found[2:]] == [
        "Newer image: postgres 16.17-alpine",
        "Newer image: crazymax/diun 4.34.0",
        "New build of debian:bookworm-slim",
    ]
    assert found[4].repeats == 2  # a second new build the same day is counted on the first
    images = c.get(f"/api/servers/{box.id}/watch").json()["images"]
    assert [(i["image"], i["running"], i["newer"], i["new_build"]) for i in images] == [
        ("crazymax/diun", "4.33.1", "4.34.0", False),
        ("debian", "bookworm-slim", "bookworm-slim", True),
        ("postgres", "16.15-alpine", "16.17-alpine", False),
    ]
    assert all(i["first_seen"] for i in images)
    assert [i["image"] for i in _posture(db, box)["watch"]["images"]] == [
        "crazymax/diun",
        "debian",
        "postgres",
    ]


def test_a_bumped_pin_clears_its_row(db: Session, diun: dict[str, str], tmp_path: Path) -> None:
    box = _local(db)
    c = client()
    notice = _notice("docker.io/library/postgres:16.16-alpine")
    assert c.post("/internal/hooks/diun", json=notice, headers=diun).status_code == 204
    db.expire_all()
    assert [i["newer"] for i in newer_images.listed(db, box)] == ["16.16-alpine"]
    (tmp_path / "images.yml").write_text(IMAGES_YML.replace("16.15-alpine", "16.16-alpine"))
    assert newer_images.listed(db, box) == []


def test_a_notice_with_the_alert_switched_off_is_listed_only(
    db: Session, diun: dict[str, str]
) -> None:
    box = _local(db)
    alert_topics.save(db, alert_topics.topics_on(db) - {"image_update"}, {})
    db.commit()
    c = client()
    notice = _notice("docker.io/library/postgres:16.16-alpine")
    assert c.post("/internal/hooks/diun", json=notice, headers=diun).status_code == 204
    db.expire_all()
    assert _alerts(db, "image_update") == []
    assert [i["newer"] for i in newer_images.listed(db, box)] == ["16.16-alpine"]


def test_diun_is_wired_to_the_api_without_a_socket_or_a_public_path() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    diun_service, api = compose["services"]["diun"], compose["services"]["api"]
    env = diun_service["environment"]
    assert env["DIUN_NOTIF_WEBHOOK_ENDPOINT"] == "http://api:8000/internal/hooks/diun"
    assert env["DIUN_NOTIF_WEBHOOK_METHOD"] == "POST"
    assert env["DIUN_NOTIF_WEBHOOK_HEADERS_AUTHORIZATION"] == "Bearer ${DIUN_WEBHOOK_TOKEN:-}"
    assert "docker.sock" not in str(diun_service)  # still the file provider
    assert env["DIUN_PROVIDERS_FILE_FILENAME"] == "/etc/diun/images.yml"
    # Only the api gets the token, and it reads the same list Diun watches.
    assert api["environment"]["DIUN_WEBHOOK_TOKEN"] == "${DIUN_WEBHOOK_TOKEN:-}"
    assert "DIUN_WEBHOOK_TOKEN" not in compose["x-app-env"]
    assert "./infra/diun/images.yml:/etc/secflash/diun-images.yml:ro" in api["volumes"]
    assert "ports" not in api  # nothing but Caddy reaches the api from outside
    # Caddy passes /api on and nothing else, so /internal never answers from the internet.
    caddy = (ROOT / "infra" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "/internal" not in caddy
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert install.count("DIUN_WEBHOOK_TOKEN=$(rand 40)") == 2  # a new install and an old one


def test_the_real_image_list_is_read() -> None:
    text = (ROOT / "infra" / "diun" / "images.yml").read_text(encoding="utf-8")
    names = newer_images.NAME_LINE.findall(text)
    assert len(names) >= 8 and "docker.io/library/postgres:16.15-alpine" in names
    assert all(newer_images.IMAGE.match(n) for n in names)


def test_image_names_and_tags() -> None:
    assert newer_images.split("docker.io/library/postgres:16.15-alpine") == (
        "docker.io/library/postgres",
        "16.15-alpine",
    )
    assert newer_images.split("localhost:5000/app") == ("localhost:5000/app", "latest")
    assert newer_images.split("mcr.microsoft.com/playwright/python:v1.56.0-noble@sha256:ab") == (
        "mcr.microsoft.com/playwright/python",
        "v1.56.0-noble",
    )
    assert newer_images.version("v1.56.0-noble") == [1, 56, 0]
    assert newer_images.short("docker.io/library/caddy") == "caddy"
    assert newer_images.short("mcr.microsoft.com/playwright/python") == (
        "mcr.microsoft.com/playwright/python"
    )
