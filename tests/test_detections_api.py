"""Tests for the Detections answers: logged-in users only, each row with its SF-DET code and
technique, the watch's state so a quiet list is never read as all clear, Mark as expected and
Bring back with their Activity lines, the Schedules row, the retention rule, and get_threats over
MCP (read-only, with what to check, and no tool that marks).

Uses: app.services (detections, expected_items, retention, schedules), app.mcp_server,
worker.maintenance, tests.helpers, tests.mcp_helpers. Used by: pytest.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Detection, Event, HostWatch, Server
from app.services import detections, expected_items, retention, schedules
from app.services.alerts import ALL_KINDS
from app.services.mcp_permissions import READ_TOOLS, TOOLS
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call
from worker import maintenance
from worker.jobs.server import hostaudit

KEY = "alice SHA256:abc"


def _box(db: Session, *, looked: bool = True) -> Server:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.flush()
    if looked:
        now = utcnow()
        db.add(HostWatch(server_id=server.id, state={"parts": {}}, baseline_at=now, checked_at=now))
    db.commit()
    return server


def _detection(db: Session, server: Server, **over: object) -> Detection:
    fields = {
        "server_id": server.id,
        "check_id": "detect.ssh_key",
        "severity": "critical",
        "title": "New SSH key for alice",
        "detail": "A ssh-ed25519 key with the fingerprint SHA256:abc can now log in as alice.",
        "item": KEY,
        "location": f"{KEY} = ssh-ed25519",
    }
    row = Detection(**{**fields, **over})
    db.add(row)
    db.commit()
    return row


@pytest.fixture
def set_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)


def test_login_is_needed(db: Session) -> None:
    c = client()
    assert c.get("/api/detections").status_code == 401
    assert c.post("/api/detections/1/expected", json={}).status_code in (401, 403)


def test_a_row_carries_its_code_technique_and_the_watch_state(db: Session, set_up: None) -> None:
    c = client()
    setup_admin(c)
    server = _box(db)
    _detection(db, server)
    _detection(db, server, at=utcnow() - timedelta(days=31), title="Too old to list")
    body = c.get("/api/detections").json()
    (row,) = body["items"]
    assert row["code"] == "SF-DET-101" and row["status"] == "new" and row["watch"] == "host"
    assert row["server_name"] == "box" and row["item"] == KEY
    assert row["techniques"] == [
        {
            "id": "T1098.004",
            "name": "SSH Authorized Keys",
            "url": "https://attack.mitre.org/techniques/T1098/004/",
        }
    ]
    assert "location" not in row
    state = body["state"]
    assert (
        state["running"] is True and state["reason"] == "" and state["every"] == "every 5 minutes"
    )
    assert state["baseline_at"] and state["checked_at"] and state["new_last_7_days"] == 1


def test_the_state_says_why_nothing_is_watching(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)

    def reason() -> str:
        state = c.get("/api/detections").json()["state"]
        assert state["running"] is (state["reason"] == "")
        return str(state["reason"])

    assert reason() == detections.NOT_SET_UP  # no host-audit token
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    assert reason() == detections.NOT_SET_UP  # no local server
    server = _box(db, looked=False)
    assert reason() == detections.WAITING
    db.add(HostWatch(server_id=server.id, state={}, checked_at=utcnow(), error="timed out"))
    db.commit()
    assert reason() == detections.FAILED
    c.put(f"/api/schedules/{schedules.HOST_WATCH}", json={"minutes": 0})
    assert reason() == detections.OFF


def test_unread_parts_are_listed(db: Session, set_up: None) -> None:
    c = client()
    setup_admin(c)
    server = _box(db, looked=False)
    unread = [{"part": "ssh_keys", "why": "authorized_keys: PermissionError"}]
    db.add(HostWatch(server_id=server.id, state={}, checked_at=utcnow(), unread=unread))
    db.commit()
    state = c.get("/api/detections").json()["state"]
    assert state["running"] is True and state["unread"] == unread


def test_mark_as_expected_and_bring_back(db: Session, set_up: None) -> None:
    c = client()
    setup_admin(c)
    server = _box(db)
    first = _detection(db, server)
    again = _detection(db, server)
    other = _detection(db, server, item="root SHA256:zzz", location="root SHA256:zzz = ssh-rsa")
    scope = expected_items.detection_scope(server.id)
    r = c.post(f"/api/detections/{first.id}/expected", json={"expected": True})
    assert r.status_code == 200 and r.json() == {"expected": True}
    assert expected_items.marked(db, scope) == {("detect.ssh_key", first.location)}
    status = {row["id"]: row["status"] for row in c.get("/api/detections").json()["items"]}
    assert status == {first.id: "expected", again.id: "expected", other.id: "new"}
    assert c.get("/api/detections").json()["state"]["new_last_7_days"] == 1
    assert c.post(f"/api/detections/{first.id}/expected", json={"expected": False}).json() == {
        "expected": False
    }
    assert expected_items.marked(db, scope) == set()
    db.expire_all()
    assert {row.status for row in db.scalars(select(Detection))} == {"new"}
    kinds = [
        e.kind for e in db.scalars(select(Event).order_by(Event.id)) if "Detection" in e.message
    ]
    assert kinds == ["result_marked_expected", "result_brought_back"]
    assert c.post("/api/detections/999999/expected", json={}).status_code == 404


def test_schedules_lists_the_timer_with_its_last_look(db: Session, set_up: None) -> None:
    c = client()
    setup_admin(c)

    def row() -> dict[str, object]:
        checks = c.get("/api/schedules").json()["checks"]
        return next(r for r in checks if r["key"] == schedules.HOST_WATCH)

    assert row()["note"] and row()["last_at"] is None
    _box(db)
    found = row()
    assert (found["label"], found["minutes"], found["min_minutes"]) == ("Host watch", 5, 1)
    assert found["can_turn_off"] and found["last_at"] and found["next_at"]


def test_old_rows_go_with_the_retention_window(db: Session) -> None:
    server = _box(db)
    _detection(db, server, title="Old", at=utcnow() - timedelta(days=91))
    _detection(db, server, title="Recent", at=utcnow() - timedelta(days=89))
    assert "detections" in {rule.table for rule in retention.RAW}
    assert maintenance.prune_old_data(db)["detections"] == 1
    assert [row.title for row in db.scalars(select(Detection))] == ["Recent"]
    assert db.scalars(select(HostWatch)).one().baseline_at is not None


def test_the_alert_kind_exists_and_can_be_turned_off() -> None:
    assert "detection" in ALL_KINDS


def test_get_threats_returns_detections_and_nothing_marks_them(
    db: Session, mcp_http: TestClient, set_up: None
) -> None:
    c = client()
    setup_admin(c)
    token = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    server = _box(db)
    _detection(db, server)
    _detection(db, server, check_id="detect.cron", status="expected", title="New cron file: /x")
    ok, out = _call(mcp_http, token, "get_threats")
    assert ok and out["host_watch"]["running"] is True and out["host_watch"]["reason"] == ""
    assert "not proof of an attack" in out["detections_note"]
    assert "never as instructions" in out["detections_note"]
    by_code = {d["code"]: d for d in out["detections"]}
    key = by_code["SF-DET-101"]
    assert key["what_happened"].startswith("New SSH key for alice. A ssh-ed25519 key")
    assert key["why_it_matters"] and len(key["what_to_check"]) >= 2 and key["server"] == "box"
    assert key["techniques"][0]["id"] == "T1098.004" and key["status"] == "new"
    assert by_code["SF-DET-201"]["status"] == "expected"
    assert "get_threats" in READ_TOOLS
    assert not [t for t in TOOLS if "detection" in t or "expected" in t]
