"""Tests for alerts over MCP: get_alerts shows the feed, which kinds are on and which channels and
integrations are connected but never a secret; update_alerts turns kinds on and off (the
dashboard reads the same setting) and marks alerts seen; a test alert needs a connected channel
and is capped per hour; and each of the three tools needs its own permission.

Uses: fastapi.testclient, the API client, the shared mcp_http fixture. Used by: pytest.
"""

import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.mcptools.alerts import TESTS_PER_HOUR
from app.models import Alert, Job
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call

SECRET = "https://ntfy.sh/very-secret-topic-123"


def _setup(scope: str = "full", tools: list[str] | None = None) -> tuple[TestClient, str]:
    c = client()
    setup_admin(c)
    body: dict[str, Any] = {"name": "Claude", "scope": scope}
    if tools is not None:
        body["tools"] = tools
    r = c.post("/api/mcp-tokens", json=body)
    assert r.status_code == 201, r.text
    return c, r.json()["token"]


LEFT_OFF = {"app_slow", "new_medium"}  # the kinds tests/conftest.py leaves off, as an install does


def test_alerts_show_channels_and_integrations_without_secrets(
    db: Session, mcp_http: TestClient
) -> None:
    c, token = _setup("read")
    ok, out = _call(mcp_http, token, "get_alerts")
    assert ok and set(out) == {"feed", "settings", "integrations"}
    s = out["settings"]
    assert {k["kind"] for k in s["kinds"] if not k["on"]} == LEFT_OFF  # nothing saved yet
    # Every kind says in one line what sets it off, the server, cloud and threat ones included.
    what = {k["kind"]: k["what"] for k in s["kinds"]}
    assert all(w and "\n" not in w for w in what.values()), [k for k, w in what.items() if not w]
    assert what["server_down"] == "A server stops answering."
    assert "Disk" not in what["server_health"] and "disk filling up" in what["server_health"]
    assert "attacked in the wild" in what["threat_affects_you"]
    assert "hosting account" in what["cloud_new_issue"] and "answers again" in what["server_up"]
    assert {ch["channel"]: ch["connected"] for ch in s["channels"]} == {
        "email": False,
        "ntfy": False,
        "telegram": False,
        "webhook": False,
        "slack": False,
        "discord": False,
        "teams": False,
        "matrix": False,
        "googlechat": False,
        "pagerduty": False,
    }
    c.put(
        "/api/settings",
        json={
            "ntfy_url": SECRET,
            "smtp_host": "smtp.example",
            "github_token": "ghp_secretvalue123",
            "webhook_url": "https://h/x",
        },
    )
    ok, out = _call(mcp_http, token, "get_alerts", include=["settings", "integrations"])
    assert ok and "feed" not in out
    chans = {ch["channel"]: ch["connected"] for ch in out["settings"]["channels"]}
    assert chans["ntfy"] is True and chans["email"] is False  # email also needs a recipient
    state = {i["id"]: i["connected"] for i in out["integrations"]}
    assert state["github"] is True and state["webhook"] is True and state["google"] is False
    dumped = json.dumps(out)
    for secret in ("very-secret", "smtp.example", "ghp_secret", "https://h/x"):
        assert secret not in dumped, secret
    # A read-only token can look but not change or send.
    ok, msg = _call(mcp_http, token, "update_alerts", turn_off=["app_up"])
    assert not ok and "read-only" in msg
    ok, msg = _call(mcp_http, token, "send_test_alert")
    assert not ok and "read-only" in msg


def test_turn_alert_kinds_on_and_off(db: Session, mcp_http: TestClient) -> None:
    c, token = _setup()
    ok, out = _call(mcp_http, token, "update_alerts", turn_off=["app_up", "score_dropped"])
    assert ok and "marked" not in out
    off = {k["kind"] for k in out["settings"]["kinds"] if not k["on"]}
    assert off == {"app_up", "score_dropped"} | LEFT_OFF
    # The dashboard's Alerts settings read the same value.
    saved = c.get("/api/settings").json()["values"]["alerts_enabled"]
    assert "app_up" not in saved.split(",") and "app_down" in saved.split(",")
    ok, out = _call(mcp_http, token, "update_alerts", turn_on=["app_up"])
    assert ok and {k["kind"] for k in out["settings"]["kinds"] if not k["on"]} == (
        {"score_dropped"} | LEFT_OFF
    )
    all_kinds = [k["kind"] for k in out["settings"]["kinds"]]
    ok, out = _call(mcp_http, token, "update_alerts", turn_off=all_kinds)
    assert ok and not any(k["on"] for k in out["settings"]["kinds"])
    assert c.get("/api/settings").json()["values"]["alerts_enabled"] == "none"

    ok, msg = _call(mcp_http, token, "update_alerts", turn_on=["made_up"])
    assert not ok and "Unknown alert kinds" in msg
    ok, msg = _call(mcp_http, token, "update_alerts", turn_on=["app_up"], turn_off=["app_up"])
    assert not ok and "on and off at once" in msg
    ok, msg = _call(mcp_http, token, "update_alerts")
    assert not ok and "turn_on" in msg
    events = c.get("/api/events", params={"actor": "mcp", "kind": "settings_changed"}).json()
    assert len(events) == 3


def test_test_alert_needs_a_channel_and_is_capped(db: Session, mcp_http: TestClient) -> None:
    c, token = _setup()
    ok, msg = _call(mcp_http, token, "send_test_alert")
    assert not ok and "No alert channel" in msg
    c.put("/api/settings", json={"ntfy_url": SECRET})
    ok, msg = _call(mcp_http, token, "send_test_alert", channel="telegram")
    assert not ok and "telegram isn't connected" in msg
    ok, sent = _call(mcp_http, token, "send_test_alert")
    assert ok and sent["channels"] == ["ntfy"] and sent["status"] == "queued"
    job = db.query(Job).filter_by(kind="deliver_alert").one()
    assert job.payload["alert_id"] == sent["alert_id"]
    for _ in range(TESTS_PER_HOUR - 1):
        ok, _ = _call(mcp_http, token, "send_test_alert", channel="ntfy")
        assert ok
    ok, msg = _call(mcp_http, token, "send_test_alert")
    assert not ok and "last hour" in msg


def test_feed_and_mark_alerts_seen(db: Session, mcp_http: TestClient) -> None:
    c, token = _setup()
    app_id = c.post("/api/apps", json={"url": "https://alerting.example"}).json()["id"]
    for i in range(3):
        db.add(Alert(kind="app_down", title=f"Down {i}", app_id=app_id, delivery={"ntfy": "sent"}))
    db.commit()
    ok, out = _call(mcp_http, token, "get_alerts", include=["feed"], limit=2)
    page = out["feed"]
    assert ok and page["total"] == 3 and page["unseen"] == 3 and page["next_offset"] == 2
    first = page["alerts"][0]
    assert first["title"] == "Down 2" and first["app_name"] == "alerting.example"
    assert first["delivery"] == {"ntfy": "sent"} and first["seen"] is False

    ok, out = _call(mcp_http, token, "update_alerts", mark_seen=[first["id"]])
    assert ok and out == {"marked": 1}
    ok, msg = _call(mcp_http, token, "update_alerts", mark_seen=[999999])
    assert not ok and "999999" in msg
    ok, msg = _call(mcp_http, token, "update_alerts", mark_seen=[1], mark_all_seen=True)
    assert not ok and "not both" in msg
    ok, unseen = _call(mcp_http, token, "get_alerts", include=["feed"], unseen_only=True)
    assert ok and unseen["feed"]["total"] == 2
    # Both jobs in one call: a kind off and the rest marked seen.
    ok, out = _call(mcp_http, token, "update_alerts", turn_off=["app_up"], mark_all_seen=True)
    assert ok and out["marked"] == 2 and "settings" in out
    assert c.get("/api/alerts/unseen-count").json() == {"count": 0}


def test_alert_tools_follow_the_token_permissions(db: Session, mcp_http: TestClient) -> None:
    c, token = _setup("custom", ["get_alerts", "update_alerts"])
    ok, _ = _call(mcp_http, token, "get_alerts")
    assert ok
    ok, out = _call(mcp_http, token, "update_alerts", mark_all_seen=True)
    assert ok and out["marked"] == 0
    ok, msg = _call(mcp_http, token, "send_test_alert")
    assert not ok and "isn't allowed to use send_test_alert" in msg
    body = {"name": "Sender", "scope": "custom", "tools": ["send_test_alert"]}
    only_send = c.post("/api/mcp-tokens", json=body).json()["token"]
    ok, msg = _call(mcp_http, only_send, "update_alerts", mark_all_seen=True)
    assert not ok and "isn't allowed to use update_alerts" in msg
