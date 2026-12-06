"""Tests for muting an app's alerts: a muted app's alerts stay in the feed but no channel gets them
("muted"); App down still goes out unless the mute covers it; a timed mute ends by itself; held
alerts of an app muted while they waited are dropped from their bundle; test alerts and other apps
are untouched; the API is admins only and checks the time; MCP get_app shows it and
update_app_settings changes it (admin tokens).

Uses: app.services (alert_mute, alerts, channel_rules, settings), worker.jobs.deliver, respx,
tests.helpers, tests.mcp_helpers (MCP call helpers). Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertHold, App, Event
from app.services import alert_mute
from app.services import channel_rules as rules
from app.services.alerts import create_alert
from app.services.projects import default_project
from app.services.settings import set_setting
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.deliver import deliver, deliver_bundle

NTFY = "https://ntfy.example/mute"
NOW = datetime(2026, 7, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def ntfy() -> Any:
    with respx.mock(assert_all_called=False) as mock:
        yield mock.post(NTFY).mock(return_value=httpx.Response(200))


def _app(db: Session, name: str) -> App:
    a = App(project_id=default_project(db).id, name=name, url=f"https://{name}.example", host=name)
    db.add(a)
    db.commit()
    return a


def _alert(db: Session, kind: str, app: App | None) -> Alert:
    a = create_alert(db, kind, f"{kind} {app.name if app else ''}".strip(), app=app)
    db.commit()
    return a


def test_muted_app_alerts_stay_in_the_feed_but_no_channel_gets_them(db: Session, ntfy: Any) -> None:
    set_setting(db, "ntfy_url", NTFY)
    staging, shop = _app(db, "staging"), _app(db, "shop")
    alert_mute.apply(db, staging, "forever", now=NOW)
    db.commit()

    assert deliver(db, _alert(db, "new_critical", staging).id, now=NOW)["ntfy"] == "muted"
    assert deliver(db, _alert(db, "new_critical", shop).id, now=NOW)["ntfy"] == "sent"
    # App down (and back up) still go out by default.
    assert deliver(db, _alert(db, "app_down", staging).id, now=NOW)["ntfy"] == "sent"
    assert deliver(db, _alert(db, "app_up", staging).id, now=NOW)["ntfy"] == "sent"
    # Alerts about no app and test alerts are never muted.
    assert deliver(db, _alert(db, "mcp_approval", None).id, now=NOW)["ntfy"] == "sent"
    assert ntfy.call_count == 4
    assert len(db.scalars(select(Alert).where(Alert.app_id == staging.id)).all()) == 3

    alert_mute.apply(db, staging, "forever", mute_down=True, now=NOW)
    db.commit()
    assert deliver(db, _alert(db, "app_down", staging).id, now=NOW)["ntfy"] == "muted"
    assert alert_mute.mutes(staging, "test", NOW) is False


def test_timed_mute_ends_by_itself() -> None:
    app = App(name="s", url="https://s.example", host="s.example")
    app.alerts_muted, app.alerts_muted_until, app.alerts_mute_down = True, NOW, False
    assert alert_mute.mutes(app, "new_critical", NOW - timedelta(minutes=1))
    assert not alert_mute.mutes(app, "new_critical", NOW)
    assert alert_mute.mute_out(app, NOW)["muted"] is False
    assert "until" in alert_mute.describe(app, NOW - timedelta(hours=1))


def test_bad_mutes_are_refused(db: Session) -> None:
    app = _app(db, "bad")
    with pytest.raises(alert_mute.MuteInvalid):
        alert_mute.apply(db, app, "until", None, now=NOW)
    with pytest.raises(alert_mute.MuteInvalid):
        alert_mute.apply(db, app, "until", NOW - timedelta(hours=1), now=NOW)
    with pytest.raises(alert_mute.MuteInvalid):
        alert_mute.apply(db, app, "until", NOW + timedelta(days=400), now=NOW)
    with pytest.raises(alert_mute.MuteInvalid):
        alert_mute.apply(db, app, "sometimes", now=NOW)


def test_held_alerts_of_an_app_muted_while_waiting_are_dropped(db: Session, ntfy: Any) -> None:
    set_setting(db, "ntfy_url", NTFY)
    staging, shop = _app(db, "staging"), _app(db, "shop")
    rules.save_rule(
        db,
        "ntfy",
        {
            "all_apps": True,
            "app_ids": [],
            "kinds": None,
            "min_severity": None,
            "quiet_start": None,
            "quiet_end": None,
            "quiet_tz": None,
            "rate_minutes": 60,
        },
    )
    db.commit()
    first = _alert(db, "new_critical", shop)
    assert deliver(db, first.id, now=NOW)["ntfy"] == "sent"
    held_staging = _alert(db, "score_dropped", staging)
    held_shop = _alert(db, "score_dropped", shop)
    for a in (held_staging, held_shop):
        assert deliver(db, a.id, now=NOW)["ntfy"] == "held"
    alert_mute.apply(db, staging, "forever", now=NOW)
    db.commit()
    assert deliver_bundle(db, "ntfy", now=NOW + timedelta(hours=2)) == 1
    body = ntfy.calls[-1].request.content.decode()
    assert "shop" in body and "staging" not in body
    db.refresh(held_staging)
    db.refresh(held_shop)
    assert held_staging.delivery["ntfy"] == "muted" and held_shop.delivery["ntfy"] == "sent"
    assert db.scalar(select(AlertHold.id)) is None

    # Only muted alerts held: nothing is sent and the holds go.
    later = _alert(db, "score_dropped", staging)
    db.add(AlertHold(channel="ntfy", alert_id=later.id, reason="rate", release_at=NOW))
    db.commit()
    calls = ntfy.call_count
    assert deliver_bundle(db, "ntfy", now=NOW + timedelta(hours=4)) == 0
    assert ntfy.call_count == calls and db.scalar(select(AlertHold.id)) is None


def test_api_sets_the_mute_admins_only(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://staging-mute.example"}).json()["id"]
    member, _ = invite_user(c)
    r = member.patch(f"/api/apps/{app_id}", json={"alerts_mute": "forever"})
    assert r.status_code == 403
    until = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    r = c.patch(
        f"/api/apps/{app_id}",
        json={"alerts_mute": "until", "alerts_muted_until": until, "alerts_mute_down": True},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["alerts_mute_active"] and out["alerts_mute_down"] and out["alerts_muted_until"]
    r = c.patch(f"/api/apps/{app_id}", json={"alerts_mute": "until"})
    assert r.status_code == 422
    r = c.patch(f"/api/apps/{app_id}", json={"alerts_mute_down": False})
    assert r.status_code == 422  # only with alerts_mute
    r = c.patch(f"/api/apps/{app_id}", json={"alerts_mute": "off"})
    assert r.status_code == 200 and r.json()["alerts_mute_active"] is False
    msgs = [e.message for e in db.scalars(select(Event).where(Event.kind == "settings_changed"))]
    assert any("Alerts muted until" in m for m in msgs) and any("Alerts on" in m for m in msgs)


def test_mcp_shows_and_changes_the_mute(db: Session, mcp_http: TestClient) -> None:
    c, read_token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://mute-mcp.example"}).json()["id"]
    ok, out = _call(mcp_http, read_token, "get_app", app_id=app_id)
    assert ok and out["alerts_mute"]["muted"] is False
    ok, err = _call(mcp_http, read_token, "update_app_settings", app_id=app_id, mute_alerts="off")
    assert not ok and "read-only" in err
    full = c.post("/api/mcp-tokens", json={"name": "Full", "scope": "full"}).json()["token"]
    ok, out = _call(mcp_http, full, "update_app_settings", app_id=app_id, mute_alerts="forever")
    assert ok, out
    assert out["alerts_mute"]["muted"] is True and out["alerts_mute"]["until"] is None
    ok, msg = _call(mcp_http, full, "update_app_settings", app_id=app_id, mute_app_down=True)
    assert not ok and "mute_alerts" in msg
    ok, msg = _call(
        mcp_http,
        full,
        "update_app_settings",
        app_id=app_id,
        mute_alerts="until",
        mute_until="2020-01-01T00:00:00Z",
    )
    assert not ok and "future" in msg
    ok, out = _call(mcp_http, read_token, "get_app", app_id=app_id)
    assert ok and out["alerts_mute"]["muted"] is True
    assert "App down still alerts" in out["alerts_mute"]["text"]
