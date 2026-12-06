"""Tests for the first-run checklist on Home: every step starts open and ticks itself from what is
really set up (the Google key, any alert channel, the heartbeat URL from Settings or .env, an app,
a finished report), the admin-only steps say so, and hiding it is per person.

Uses: the API client, app.services.settings, core.config. Used by: pytest.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import Scan
from app.services.settings import set_setting
from core.config import get_settings
from tests.helpers import client, invite_user, setup_admin


def _done(c: TestClient) -> dict[str, bool]:
    r = c.get("/api/home/first-run")
    assert r.status_code == 200, r.text
    return {s["id"]: s["done"] for s in r.json()["steps"]}


def test_steps_tick_from_real_state(db: Session) -> None:
    c = client()
    setup_admin(c)
    body = c.get("/api/home/first-run").json()
    assert [s["id"] for s in body["steps"]] == [
        "google_key",
        "alert_channel",
        "heartbeat",
        "first_app",
        "first_report",
    ]
    assert not any(s["done"] for s in body["steps"]) and body["all_done"] is False
    assert body["hidden"] is False
    admin_only = {s["id"] for s in body["steps"] if s["admin_only"]}
    assert admin_only == {"google_key", "alert_channel", "heartbeat"}

    set_setting(db, "google_api_key", "AIza-test")
    set_setting(db, "ntfy_url", "https://ntfy.example/topic")
    set_setting(db, "heartbeat_url", "https://hc-ping.example/abc")
    db.commit()
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    assert _done(c) == {
        "google_key": True,
        "alert_channel": True,
        "heartbeat": True,
        "first_app": True,
        "first_report": False,  # a queued report doesn't count
    }
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]})
    assert _done(c)["first_report"] is False
    db.add(Scan(app_id=app_id, kind="headers", trigger="manual", status="done"))
    db.commit()
    assert c.get("/api/home/first-run").json()["all_done"] is True


def test_email_needs_both_server_and_address(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "smtp_host", "smtp.example")
    db.commit()
    assert _done(c)["alert_channel"] is False
    set_setting(db, "alert_email_to", "me@example.com")
    db.commit()
    assert _done(c)["alert_channel"] is True


def test_heartbeat_from_env_counts(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = client()
    setup_admin(c)
    monkeypatch.setattr(get_settings(), "heartbeat_url", "https://hc-ping.example/env")
    assert _done(c)["heartbeat"] is True


def test_hiding_is_per_person(db: Session) -> None:
    c = client()
    setup_admin(c)
    member, _ = invite_user(c, "member@example.com")
    r = c.put("/api/home/first-run", json={"hidden": True})
    assert r.status_code == 200 and r.json()["hidden"] is True
    assert c.get("/api/home/first-run").json()["hidden"] is True
    assert member.get("/api/home/first-run").json()["hidden"] is False
    # A member may hide it for themselves too, and anyone can bring it back.
    assert member.put("/api/home/first-run", json={"hidden": True}).json()["hidden"] is True
    assert c.put("/api/home/first-run", json={"hidden": False}).json()["hidden"] is False
    assert member.get("/api/home/first-run").json()["hidden"] is True
