"""Tests for the test alert: by hand (every channel or one, kind "test", starts the timer over) and
on a timer (off until an admin switches it on; never with no channel, a day after the first channel
was saved, then on its timing), how it is delivered (to every channel that gets
alerts, through the rate limit, held by quiet hours, never paging PagerDuty), the channels it failed
on, the settings over the API (admins only) and the read-only MCP view.

Uses: app.services (alert_tests, channel_rules, settings), worker.jobs.deliver,
fastapi.testclient, respx. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, AlertHold, Event
from app.services import alert_tests
from app.services import channel_rules as rules
from app.services.alerts import DRILL
from app.services.settings import set_setting
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from worker.jobs.deliver import deliver, deliver_bundle

NTFY = "https://ntfy.example/test-alert"
HOOK = "https://hooks.example/test-alert"
NOON = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
# 23:00 in Zagreb in winter: inside 22:00 to 07:00 quiet hours. MORNING is 07:30 there.
NIGHT = datetime(2026, 11, 10, 22, 0, tzinfo=UTC)
MORNING = datetime(2026, 11, 11, 6, 30, tzinfo=UTC)
RULE = {
    "all_apps": True,
    "app_ids": [],
    "kinds": None,
    "min_severity": None,
    "quiet_start": None,
    "quiet_end": None,
    "quiet_tz": None,
    "rate_minutes": 0,
}


@pytest.fixture
def sent() -> Any:
    with respx.mock(assert_all_called=False) as mock:
        yield (
            mock.post(NTFY).mock(return_value=httpx.Response(200)),
            mock.post(HOOK).mock(return_value=httpx.Response(200)),
        )


def _connect(db: Session, *keys: str) -> None:
    for key in keys or ("ntfy_url",):
        set_setting(db, key, {"ntfy_url": NTFY, "webhook_url": HOOK}.get(key, "routing-key"))
    db.commit()


def _switch_on(db: Session, days: int = 30) -> None:
    alert_tests.save_config(db, {"enabled": True, "days": days})
    db.commit()


def _timed(db: Session) -> Alert:
    """A timed test, made as the worker makes it."""
    alert = alert_tests._make(db, alert_tests.TIMED)
    db.commit()
    return alert


# --- the timer ---------------------------------------------------------------------------------


def test_off_until_switched_on(db: Session) -> None:
    _connect(db)
    far = utcnow() + timedelta(days=400)
    status = alert_tests.status(db, far)
    assert status["enabled"] is False and status["days"] == 30
    assert status["channels"] == ["ntfy"] and status["next_at"] is None
    assert alert_tests.queue_due_test(db, far) is False
    # The old drill's saved "on" is not a choice for the test alert.
    set_setting(db, "drill_enabled", "on")
    db.commit()
    assert alert_tests.queue_due_test(db, far) is False
    assert db.scalar(select(Alert.id)) is None


def test_no_channel_no_test(db: Session) -> None:
    _switch_on(db)
    far = utcnow() + timedelta(days=400)
    assert alert_tests.queue_due_test(db, far) is False
    status = alert_tests.status(db, far)
    assert status["channels"] == [] and status["next_at"] is None and status["last"] is None


def test_first_timed_test_waits_a_day_then_follows_its_timing(db: Session) -> None:
    _connect(db)
    _switch_on(db)
    now = utcnow()
    assert alert_tests.queue_due_test(db, now) is False  # the channel was only just set up
    assert alert_tests.queue_due_test(db, now + timedelta(hours=23)) is False
    assert alert_tests.queue_due_test(db, now + timedelta(hours=25)) is True
    first = db.scalars(select(Alert)).one()
    assert first.kind == DRILL and first.title == "Test alert" and first.severity is None
    assert first.message == "If you can read this, alerts reach you."
    assert alert_tests.queue_due_test(db, now + timedelta(days=29)) is False
    assert alert_tests.status(db, now)["next_at"] == first.at + timedelta(days=30)
    assert alert_tests.queue_due_test(db, first.at + timedelta(days=30, minutes=1)) is True
    assert len(list(db.scalars(select(Alert)))) == 2


def test_timer_holds_after_the_row_is_cleaned_up(db: Session) -> None:
    _connect(db)
    _switch_on(db)
    assert alert_tests.queue_due_test(db, utcnow() + timedelta(days=2)) is True
    first = db.scalars(select(Alert)).one()
    made = first.at
    db.delete(first)  # the retention cleanup removes seen alerts
    db.commit()
    assert alert_tests.last_test(db) is None and alert_tests.last_at(db) == made
    assert alert_tests.queue_due_test(db, made + timedelta(days=29)) is False
    assert alert_tests.queue_due_test(db, made + timedelta(days=31)) is True


def test_other_timing_and_off_again(db: Session) -> None:
    _connect(db)
    later = utcnow() + timedelta(days=2)
    _switch_on(db, days=7)
    assert alert_tests.queue_due_test(db, later) is True
    first = db.scalars(select(Alert)).one()
    assert alert_tests.queue_due_test(db, first.at + timedelta(days=6)) is False
    cfg, changed = alert_tests.save_config(db, {"enabled": False, "days": 7})
    db.commit()
    assert changed and cfg.describe() == "off"
    assert alert_tests.queue_due_test(db, first.at + timedelta(days=8)) is False
    with pytest.raises(alert_tests.TimerInvalid):
        alert_tests.save_config(db, {"enabled": True, "days": 3})


def test_a_test_by_hand_starts_the_timer_over(db: Session) -> None:
    _connect(db)
    _switch_on(db, days=7)
    by_hand = alert_tests.send_now(db)
    db.commit()
    assert by_hand.kind == "test" and by_hand.title == "Test alert"
    assert alert_tests.status(db, utcnow())["next_at"] == by_hand.at + timedelta(days=7)
    # One aimed at one channel tests that channel only and leaves the timer alone.
    one = alert_tests.send_now(db, "ntfy")
    db.commit()
    assert alert_tests.last_at(db) == by_hand.at and alert_tests.last_test(db) == one


def test_a_channel_set_to_get_nothing_gets_no_test(db: Session) -> None:
    _connect(db)
    _switch_on(db)
    rules.save_rule(db, "ntfy", {**RULE, "kinds": []})
    db.commit()
    assert alert_tests.receiving(db) == []
    assert alert_tests.queue_due_test(db, utcnow() + timedelta(days=2)) is False


# --- how it is delivered -----------------------------------------------------------------------


def test_goes_to_every_channel_and_never_pages(db: Session, sent: Any) -> None:
    ntfy, hook = sent
    _connect(db, "ntfy_url", "webhook_url", "pagerduty_key")
    assert alert_tests.receiving(db) == ["ntfy", "webhook"]
    for alert in (_timed(db), alert_tests.send_now(db)):
        db.commit()
        result = deliver(db, alert.id, now=NOON)  # respx would refuse a call to PagerDuty
        assert result["ntfy"] == "sent" and result["webhook"] == "sent"
        assert result["pagerduty"] == "skipped"
        body = ntfy.calls.last.request.content.decode()
        assert body.startswith("Test alert\n\nIf you can read this, alerts reach you.")
        assert "/confirm/" not in body


def test_timed_test_ignores_the_rate_limit_and_filters(db: Session, sent: Any) -> None:
    ntfy, _ = sent
    _connect(db)
    rules.save_rule(
        db, "ntfy", {**RULE, "rate_minutes": 60, "kinds": ["app_down"], "min_severity": "critical"}
    )
    rules.mark_sent(db, "ntfy", NOON - timedelta(minutes=5))
    db.commit()
    assert deliver(db, _timed(db).id, now=NOON)["ntfy"] == "sent"
    assert ntfy.call_count == 1


def test_timed_test_waits_for_quiet_hours(db: Session, sent: Any) -> None:
    ntfy, _ = sent
    _connect(db)
    quiet = {"quiet_start": "22:00", "quiet_end": "07:00", "quiet_tz": "Europe/Zagreb"}
    rules.save_rule(db, "ntfy", {**RULE, **quiet})
    db.commit()
    alert = _timed(db)
    assert deliver(db, alert.id, now=NIGHT)["ntfy"] == "held"
    assert ntfy.call_count == 0 and db.scalars(select(AlertHold)).one().reason == "quiet"
    assert deliver_bundle(db, "ntfy", now=MORNING) == 1
    db.refresh(alert)
    assert alert.sent_at == MORNING
    # A test by hand goes out at once, quiet hours or not.
    assert deliver(db, alert_tests.send_now(db).id, now=NIGHT)["ntfy"] == "sent"


def test_the_channels_it_failed_on_are_named(db: Session) -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.post(NTFY).mock(return_value=httpx.Response(200))
        mock.post(HOOK).mock(return_value=httpx.Response(410))
        _connect(db, "ntfy_url", "webhook_url")
        alert = alert_tests.send_now(db)
        db.commit()
        with pytest.raises(RuntimeError):
            deliver(db, alert.id, now=NOON)
    db.refresh(alert)
    assert alert.delivery["ntfy"] == "sent" and alert.delivery["webhook"].startswith("error")
    last = alert_tests.status(db, NOON)["last"]
    assert last == {"id": alert.id, "at": alert.at, "failed": ["webhook"]}


# --- the API and MCP ---------------------------------------------------------------------------


def test_settings_are_for_admins(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    assert member.get("/api/alerts/chain").status_code == 403
    assert member.post("/api/alerts/test").status_code == 403
    assert member.put("/api/alerts/chain", json={}).status_code == 403
    assert client().get("/api/alerts/chain").status_code == 401
    assert admin.post("/api/alerts/drill").status_code in (404, 405)  # gone

    out = admin.get("/api/alerts/chain").json()
    assert out["test"] == {
        "enabled": False,
        "days": 30,
        "day_choices": [7, 14, 30, 90],
        "channels": [],
        "next_at": None,
        "last": None,
    }
    assert out["follow_up"]["repeat_hours"] == 4 and out["follow_up"]["reminder_days"] == 0
    body = {
        "test_enabled": True,
        "test_days": 14,
        "repeat_hours": 12,
        "repeat_channel": "webhook",
        "reminder_days": 0,
    }
    saved = admin.put("/api/alerts/chain", json=body)
    assert saved.status_code == 200, saved.text
    assert saved.json()["test"]["enabled"] is True and saved.json()["test"]["days"] == 14
    changes = [e.message for e in db.scalars(select(Event).where(Event.kind == "settings_changed"))]
    assert any("Test alert timer changed: every 14 days" in m for m in changes)
    assert admin.put("/api/alerts/chain", json={**body, "test_days": 5}).status_code == 400
    # A save that leaves the test out keeps it off.
    del body["test_enabled"], body["test_days"]
    assert admin.put("/api/alerts/chain", json=body).json()["test"]["enabled"] is False

    _connect(db)
    made = admin.post("/api/alerts/test")
    assert made.status_code == 201 and made.json()["kind"] == "test"
    assert admin.get("/api/alerts/chain").json()["test"]["last"]["id"] == made.json()["id"]
    assert "action" not in made.json()


def test_mcp_reads_the_timer_and_sends_a_test(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    token = admin.post("/api/mcp-tokens", json={"name": "Claude", "scope": "full"}).json()["token"]
    _connect(db)
    ok, out = _call(mcp_http, token, "send_test_alert")
    assert ok and out["channels"] == ["ntfy"]
    made = db.get(Alert, out["alert_id"])
    assert made is not None and made.kind == "test" and made.message.startswith("Sent over MCP")
    ok, out = _call(mcp_http, token, "get_alerts", include=["settings"])
    follow = out["settings"]["follow_up"]
    assert ok and follow["test_alert"]["enabled"] is False
    assert follow["test_alert"]["last"] == {"at": made.at.isoformat(), "failed_on": []}
    assert "drill" not in follow
    assert follow["open_issue_reminder"] == {"after_days": 0, "at_most": 4}  # off by default
