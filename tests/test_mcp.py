"""Tests for the MCP server over HTTP (as Claude calls it) and Settings → MCP tokens: no token is
refused, read-only tokens can't change anything, full tokens add apps that wait for approval and
start scans up to the hourly limits, revoked tokens stop working, Activity shows it was Claude, tool
hints and parameter docs, old tool names pointing to their replacement. The tools themselves are in
test_mcp_issues, test_mcp_apps and test_mcp_scans. Uses: tests.mcp_helpers. Used by: pytest.
"""

import json
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.agent_roles import LIBRARY
from app.db import utcnow
from app.models import App, Event, McpToken
from app.services.mcp_tokens import ADDS_PER_HOUR, SCANS_PER_HOUR
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _rpc, _token


def test_tokens_are_needed_and_shown_once(db: Session, mcp_http: TestClient) -> None:
    assert _rpc(mcp_http, None, "tools/list", {}).status_code == 401
    assert _rpc(mcp_http, "sfm_wrong", "tools/list", {}).status_code == 401
    c, token, token_id = _token("read")
    assert token.startswith("sfm_")
    listed = c.get("/api/mcp-tokens").json()
    assert listed[0]["prefix"] == token[:8] and "token" not in listed[0]
    tools = {t["name"] for t in _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]}
    assert tools == {
        "get_apps",
        "get_app",
        "get_issues",
        "get_scans",
        "get_servers",
        "get_alerts",
        "get_activity",
        "get_approvals",
        "get_threats",
        "get_inventory",
        "check_file",
        "check_package",
        "check_packages",
    }  # a read-only token sees only what it may use
    assert c.delete(f"/api/mcp-tokens/{token_id}").status_code == 204
    assert _rpc(mcp_http, token, "tools/list", {}).status_code == 401  # revoked


def test_read_only_token_reads_but_never_changes(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    ok, out = _call(mcp_http, token, "get_apps")
    assert ok and [a["id"] for a in out["apps"]] == [app_id]
    assert sum(p["app_count"] for p in out["projects"]) == 1
    for tool, args in [
        ("run_scan", {"app_id": app_id}),
        ("add_app", {"url": "https://other.example"}),
        ("update_issues", {"issue_ids": [1], "status": "open"}),
        ("update_app_settings", {"app_id": app_id, "schedule": "daily"}),
        ("update_alerts", {"mark_all_seen": True}),
        ("run_server_audit", {"server_id": 1}),
        ("send_test_alert", {}),
    ]:
        ok, msg = _call(mcp_http, token, tool, **args)
        assert not ok and "read-only" in msg, tool


def test_full_token_adds_pending_apps_and_scans_within_limits(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, token_id = _token("full")
    ok, added = _call(mcp_http, token, "add_app", url="https://new.example")
    assert ok and added["status"] == "pending"
    ok, msg = _call(mcp_http, token, "run_scan", app_id=added["app_id"])
    assert not ok and "pending" in msg  # nothing scans it before the owner approves it
    ok, msg = _call(mcp_http, token, "run_scan", app_id=added["app_id"], checks=["nope"])
    assert not ok and "Unknown checks" in msg
    ok, msg = _call(mcp_http, token, "run_scan")
    assert not ok and "app_id" in msg and "issue_ids" in msg

    app_id = c.post("/api/apps", json={"url": "https://mine.example"}).json()["id"]
    for _ in range(SCANS_PER_HOUR):
        ok, started = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
        assert ok and started["checks"] == ["headers"]
    ok, msg = _call(mcp_http, token, "run_scan", app_id=app_id)
    assert not ok and "last hour" in msg

    db.expire_all()
    assert db.get(App, added["app_id"]).added_via == "mcp"  # type: ignore[union-attr]
    by_claude = db.query(Event).filter_by(actor="mcp").count()
    assert by_claude == SCANS_PER_HOUR + 1  # the scans plus the added app
    activity = c.get("/api/events", params={"actor": "mcp"}).json()
    assert all(e["data"].get("token_id") == token_id for e in activity)


def test_tools_carry_hints_and_parameter_docs(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("full")
    tools = {
        t["name"]: t for t in _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    }
    assert len(tools) == 21
    for name, tool in tools.items():
        assert tool["description"], name
        hints = tool["annotations"]
        assert hints["readOnlyHint"] is name.startswith(("get_", "check_")), name
        for param, schema in tool["inputSchema"].get("properties", {}).items():
            if param not in ("offset", "severity", "category", "status"):
                assert schema.get("description"), (name, param)
    for name in ("run_scan", "run_server_audit", "send_test_alert"):
        assert tools[name]["annotations"]["openWorldHint"] is True
    assert tools["add_app"]["annotations"]["destructiveHint"] is False
    sev = tools["get_issues"]["inputSchema"]["properties"]["severity"]
    assert "critical" in json.dumps(sev)
    prompts = _rpc(mcp_http, token, "prompts/list", {}).json()["result"]["prompts"]
    assert [p["name"] for p in prompts] == [
        "fix_findings",
        "pentest_1_scope",
        "pentest_2_map",
        "pentest_3_plan",
        "pentest_4a_access",
        "pentest_4b_signin",
        "pentest_4c_input",
        "pentest_4d_logic",
        "pentest_4e_leaks",
        "pentest_4f_mobile",
        "pentest_5_verify",
        "pentest_6_report",
        "write_check",
        *(item.id for item in LIBRARY),
    ]
    got = _rpc(mcp_http, token, "prompts/get", {"name": "pentest_1_scope"}).json()["result"]
    assert "Step 1 of the pen test: Scope" in got["messages"][0]["content"]["text"]


def test_old_tool_names_point_to_their_replacement(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("full")
    ok, msg = _call(mcp_http, token, "list_findings")
    assert not ok and "list_findings is now part of get_issues" in msg
    ok, msg = _call(mcp_http, token, "rescan_finding", finding_id=1)
    assert not ok and "run_scan" in msg


def test_other_api_routes_still_answer(mcp_http: TestClient) -> None:
    # The MCP app is mounted under /api last; it must never swallow normal routes.
    assert mcp_http.get("/api/health").json() == {"status": "ok"}
    assert mcp_http.get("/api/openapi.json").status_code == 200


def test_add_app_is_capped_per_hour(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("full")
    for i in range(ADDS_PER_HOUR):
        ok, _ = _call(mcp_http, token, "add_app", url=f"https://n{i}.example")
        assert ok
    ok, msg = _call(mcp_http, token, "add_app", url="https://one-more.example")
    assert not ok and "last hour" in msg


def test_token_routes_keep_the_csrf_check(db: Session) -> None:
    c, _, token_id = _token("read")
    c.headers.pop("X-SecFlash")
    assert c.post("/api/mcp-tokens", json={"name": "x"}).status_code == 403
    assert c.patch(f"/api/mcp-tokens/{token_id}", json={"scope": "full"}).status_code == 403


def test_expired_tokens_stop_working(db: Session, mcp_http: TestClient) -> None:
    c = client()
    setup_admin(c)
    r = c.post("/api/mcp-tokens", json={"name": "Short", "scope": "read", "expires_in_days": 30})
    assert r.status_code == 201 and r.json()["expires_at"] is not None
    token, token_id = r.json()["token"], r.json()["id"]
    assert _rpc(mcp_http, token, "tools/list", {}).status_code == 200
    row = db.get(McpToken, token_id)
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert _rpc(mcp_http, token, "tools/list", {}).status_code == 401
    assert c.post("/api/mcp-tokens", json={"name": "x", "expires_in_days": 7}).status_code == 422
    forever = c.post("/api/mcp-tokens", json={"name": "Forever"}).json()
    assert forever["expires_at"] is None
