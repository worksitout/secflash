"""Tests for alert channel rules over the API and MCP: the Notifications page's read and save
(admins only, checked fields, the change logged with the person's name, the default stored as no
row), and update_alert_rules over MCP (get_alerts shows the rules, partial changes, reset, logged
as the token; Ask first under the careful preset, refused for read-only and members' tokens).

Uses: fastapi.testclient, tests.helpers, tests.mcp_helpers, the shared mcp_http fixture.
Used by: pytest.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import ChannelRule
from app.services import mcp_permissions as perms
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.test_mcp_approvals import _waiting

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


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def test_read_and_save_rules(db: Session) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://rules.example"}).json()["id"]
    c.put("/api/settings", json={"ntfy_url": "https://ntfy.example/secret-topic"})
    out = c.get("/api/alerts/rules").json()
    assert out["time_zone"] == "UTC" and out["always_now"] == ["app_down", "server_down"]
    assert "Site down" in out["always_now_text"]
    assert [a["id"] for a in out["apps"]] == [app_id]
    chans = {ch["channel"]: ch for ch in out["channels"]}
    assert list(chans) == [
        "email",
        "ntfy",
        "telegram",
        "webhook",
        "slack",
        "discord",
        "teams",
        "matrix",
        "googlechat",
        "pagerduty",
    ]
    assert chans["ntfy"]["connected"] and not chans["email"]["connected"]
    assert chans["ntfy"]["rule"]["is_default"] and chans["ntfy"]["held"] == 0
    assert "secret-topic" not in str(out)

    body = {
        **RULE,
        "all_apps": False,
        "app_ids": [app_id],
        "kinds": ["app_down", "new_leak"],
        "min_severity": "critical",
        "quiet_start": "22:00",
        "quiet_end": "07:00",
        "quiet_tz": "Europe/Zagreb",
        "rate_minutes": 15,
    }
    r = c.put("/api/alerts/rules/ntfy", json=body)
    assert r.status_code == 200, r.text
    rule = r.json()["rule"]
    assert rule["app_ids"] == [app_id] and rule["kinds"] == ["app_down", "new_leak"]
    assert rule["rate_minutes"] == 15 and not rule["is_default"]
    events = c.get("/api/events", params={"kind": "settings_changed"}).json()
    assert events[0]["user_name"] == "User 1"
    assert "Alert rule for ntfy changed" in events[0]["message"]
    assert "quiet 22:00 to 07:00 (Europe/Zagreb)" in events[0]["message"]

    bad = c.put("/api/alerts/rules/ntfy", json={**RULE, "quiet_start": "22:00"})
    assert bad.status_code == 400 and "both a start and an end" in bad.json()["detail"]
    assert c.put("/api/alerts/rules/pigeon", json=RULE).status_code == 422
    assert c.put("/api/alerts/rules/ntfy", json={**RULE, "rate_minutes": -1}).status_code == 422

    # Saving the default again stores no row; saving the same rule twice logs once.
    assert c.put("/api/alerts/rules/ntfy", json=RULE).json()["rule"]["is_default"]
    assert db.get(ChannelRule, "ntfy") is None
    c.put("/api/alerts/rules/ntfy", json=RULE)
    events = c.get("/api/events", params={"kind": "settings_changed"}).json()
    assert len([e for e in events if "Alert rule" in e["message"]]) == 2


def test_members_cant_read_or_change_rules(db: Session) -> None:
    admin = _admin()
    member, _ = invite_user(admin)
    assert member.get("/api/alerts/rules").status_code == 403
    assert member.put("/api/alerts/rules/ntfy", json=RULE).status_code == 403


def _token(c: TestClient, scope: str) -> str:
    r = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": scope})
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


def test_update_alert_rules_over_mcp(db: Session, mcp_http: TestClient) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://mcp-rules.example"}).json()["id"]
    token = _token(c, "full")
    ok, out = _call(mcp_http, token, "get_alerts", include=["settings"])
    assert ok and "Site down" in out["settings"]["always_now"]
    ntfy = next(ch for ch in out["settings"]["channels"] if ch["channel"] == "ntfy")
    assert ntfy["rule"]["is_default"] and ntfy["held"] == 0

    ok, out = _call(
        mcp_http,
        token,
        "update_alert_rules",
        channel="ntfy",
        apps=[app_id],
        min_severity="critical",
        quiet_start="23:00",
        quiet_end="06:30",
    )
    assert ok and out["changed"], out
    rule = out["rule"]
    assert rule["all_apps"] is False and rule["app_ids"] == [app_id]
    assert rule["min_severity"] == "critical" and rule["quiet_tz"] is None
    assert rule["connected"] is False  # the rule exists without a connected channel

    # Partial: only the rate limit changes, the rest stays.
    ok, out = _call(mcp_http, token, "update_alert_rules", channel="ntfy", rate_limit_minutes=30)
    assert ok and out["rule"]["rate_minutes"] == 30 and out["rule"]["quiet_start"] == "23:00"
    ok, out = _call(
        mcp_http, token, "update_alert_rules", channel="ntfy", quiet_off=True, kinds=["app_down"]
    )
    assert ok and out["rule"]["quiet_start"] is None and out["rule"]["kinds"] == ["app_down"]
    # The dashboard reads the same rule.
    dash = {ch["channel"]: ch for ch in c.get("/api/alerts/rules").json()["channels"]}
    assert (
        dash["ntfy"]["rule"]["kinds"] == ["app_down"] and dash["ntfy"]["rule"]["rate_minutes"] == 30
    )

    checks: list[tuple[dict[str, Any], str]] = [
        ({}, "Nothing to change"),
        ({"reset": True, "rate_limit_minutes": 5}, "reset alone"),
        ({"quiet_off": True, "quiet_start": "22:00"}, "not both"),
        ({"quiet_start": "22:00"}, "both a start and an end"),
        ({"kinds": ["pigeon"]}, "Unknown alert kinds"),
        ({"apps": [999999]}, "999999"),
    ]
    for args, words in checks:
        ok, msg = _call(mcp_http, token, "update_alert_rules", channel="ntfy", **args)
        assert not ok and words in msg, (args, msg)

    ok, out = _call(mcp_http, token, "update_alert_rules", channel="ntfy", reset=True)
    assert ok and out["rule"]["is_default"] and db.get(ChannelRule, "ntfy") is None
    events = c.get("/api/events", params={"actor": "mcp", "kind": "settings_changed"}).json()
    assert len(events) == 4
    assert all("over MCP (Claude)" in e["message"] for e in events)
    assert events[0]["user_name"] == "User 1"


def test_update_alert_rules_modes_and_role_cap(db: Session, mcp_http: TestClient) -> None:
    assert perms.preset_modes("careful")["update_alert_rules"] == "ask"
    assert perms.preset_modes("read")["update_alert_rules"] == "block"
    assert perms.preset_modes("full")["update_alert_rules"] == "allow"
    assert perms.TOOLS["update_alert_rules"].group == "change"
    assert "update_alert_rules" in perms.ADMIN_TOOLS
    # An older custom map that never named the tool blocks it (deny by default).
    assert perms.modes_of("custom", {"get_alerts": "allow"})["update_alert_rules"] == "block"

    c = _admin()
    ok, msg = _call(mcp_http, _token(c, "read"), "update_alert_rules", channel="ntfy", reset=True)
    assert not ok and "read-only" in msg

    careful = _token(c, "careful")
    out = _waiting(mcp_http, careful, "update_alert_rules", channel="email", rate_limit_minutes=10)
    assert db.get(ChannelRule, "email") is None  # nothing changed yet
    r = c.post(f"/api/mcp-approvals/{out['approval_id']}/approve")
    assert r.status_code == 200 and r.json()["status"] == "done", r.text
    db.expire_all()
    saved = db.get(ChannelRule, "email")
    assert saved is not None and saved.rate_minutes == 10

    member, _ = invite_user(c)
    r = member.post("/api/mcp-tokens", json={"name": "Mine", "scope": "full"})
    ok, msg = _call(mcp_http, r.json()["token"], "update_alert_rules", channel="ntfy", reset=True)
    assert not ok and "belongs to a member" in msg
