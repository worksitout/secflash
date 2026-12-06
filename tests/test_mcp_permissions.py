"""Tests for per-tool MCP permissions: every tool is in the catalogue (deny by default) in exactly
one group, read tools carry the read hint, a custom token lists and may call only its allowed
tools, each of the 21 tools is refused when it is Block, the owner can change a token's modes
after creation (it applies at once), the presets (read only, careful, full access) and their
modes, a custom map equal to a preset is stored as it, attack-style checks are refused whatever
is set, tokens made before per-tool permissions keep behaving as before, and maps stored with the
old 29 tool names get their replacements, never a tool from another group.

Uses: fastapi.testclient, the API client, the shared mcp_http fixture, app.services.mcp_permissions.
Used by: pytest.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.mcp_server import build_server
from app.models import McpToken, User
from app.services import mcp_permissions as perms
from app.services.mcp_tokens import hash_token
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _rpc

# The catalogue before the tools were merged: each old tool and its group.
OLD_GROUPS = {
    **dict.fromkeys(
        [
            "list_projects",
            "list_apps",
            "get_app",
            "list_findings",
            "get_finding",
            "list_reports",
            "get_latest_report",
            "export_report",
            "get_re_plan",
            "get_scan",
            "get_scan_scope",
            "list_servers",
            "get_server_posture",
            "get_alert_settings",
            "list_alerts",
            "list_scans",
            "list_activity",
            "get_speed",
            "get_integrations",
        ],
        "read",
    ),
    **dict.fromkeys(
        [
            "add_app",
            "set_finding_status",
            "set_schedule",
            "set_scan_scope",
            "set_alert_kinds",
            "mark_alerts_seen",
        ],
        "change",
    ),
    **dict.fromkeys(["run_scan", "rescan_finding", "run_server_audit"], "scan"),
    "send_test_alert": "notify",
}

# A harmless call per tool, used to check each tool is refused when it isn't ticked.
CALLS: dict[str, dict[str, Any]] = {
    "get_apps": {},
    "get_app": {"app_id": 1},
    "get_issues": {},
    "get_scans": {},
    "get_servers": {},
    "get_alerts": {},
    "get_activity": {},
    "get_approvals": {},
    "get_threats": {},
    "get_inventory": {"app_id": 1},
    "add_app": {"url": "https://x.example"},
    "update_issues": {"issue_ids": [1], "status": "open"},
    "update_app_settings": {"app_id": 1, "schedule": "daily"},
    "update_alerts": {"mark_all_seen": True},
    "run_scan": {"app_id": 1},
    "run_server_audit": {"server_id": 1},
    "send_test_alert": {},
    "update_alert_rules": {"channel": "ntfy", "reset": True},
    "check_file": {"path": "src/a.py", "content": "x = 1\n"},
    "check_package": {"ecosystem": "nope", "name": "x"},
    "check_packages": {"ecosystem": "nope", "packages": [{"name": "x"}]},
}


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _listed(mcp_http: TestClient, token: str) -> set[str]:
    r = _rpc(mcp_http, token, "tools/list", {})
    return {t["name"] for t in r.json()["result"]["tools"]}


def _new(c: TestClient, **body: Any) -> dict[str, Any]:
    r = c.post("/api/mcp-tokens", json={"name": "Picked", **body})
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_every_tool_is_in_the_catalogue_with_the_right_hint() -> None:
    server = build_server()
    tools = {t.name: t for t in server._tool_manager.list_tools()}
    # Outside the catalogue = never callable. The danger-zone tools are apart from it: no mode
    # or preset reaches them, only their own switch (tests/test_mcp_danger.py).
    danger = set(perms.DANGER_TOOLS)
    assert set(tools) - danger == set(perms.TOOLS) == set(CALLS)
    assert len(tools) == 21 + 4 and danger <= set(tools)
    for name in danger:
        hints = tools.pop(name).annotations
        assert hints and hints.destructive_hint and not hints.read_only_hint, name
    for name, tool in tools.items():
        read_hint = bool(tool.annotations and tool.annotations.read_only_hint)
        assert read_hint == (perms.group_of(name) == "read"), name
        assert perms.group_of(name) in {g.id for g in perms.GROUPS}, name
    assert not any(k in name for name in perms.TOOLS for k in ("zap", "load", "attack"))


def test_old_names_map_within_their_group() -> None:
    assert set(perms.RENAMED) | (set(OLD_GROUPS) & set(perms.TOOLS)) == set(OLD_GROUPS)
    for old, group in OLD_GROUPS.items():
        new = perms.RENAMED.get(old, old)
        assert new in perms.TOOLS, old
        assert perms.TOOLS[new].group == group, (old, new)  # never widens into another group
    # Every old read tool together is today's read tools, and every old tool all of them
    # (get_approvals, update_alert_rules, get_threats, get_inventory, check_file, check_package
    # and check_packages came later).
    later = {
        "get_approvals",
        "get_threats",
        "get_inventory",
        "check_file",
        "check_package",
        "check_packages",
    }
    assert perms.current_names([o for o, g in OLD_GROUPS.items() if g == "read"]) == (
        perms.READ_TOOLS - later
    )
    assert perms.current_names(list(OLD_GROUPS)) == perms.ALL_TOOLS - later - {"update_alert_rules"}


def test_catalogue_route_lists_groups_and_what_never_runs(db: Session) -> None:
    c = _admin()
    cat = c.get("/api/mcp-tokens/catalogue").json()
    assert [g["id"] for g in cat["groups"]] == [g.id for g in perms.GROUPS]
    names = {t["name"] for g in cat["groups"] for t in g["tools"]}
    assert names == set(perms.TOOLS)
    assert set(cat["read_tools"]) == perms.READ_TOOLS
    assert any("Ask first" in line for line in cat["never"])
    assert any("Read keys" in line for line in cat["never"])
    # Attack-style checks are a danger-zone switch now, off unless an admin turns it on.
    assert any("ZAP full scan" in d["text"] and "load test" in d["text"] for d in cat["danger"])
    # The pen-test chain's six prompts, in run order, each with the text to copy, then check as
    # you write with its setup files.
    chain, write = cat["chains"]
    assert write["id"] == "write" and [b["file"] for b in write["setup"]][:3] == [
        ".claude/settings.json",
        ".claude/settings.json",
        ".cursor/rules/secflash.mdc",
    ]
    assert [r["step"] for r in chain["roles"]] == [
        "1",
        "2",
        "3",
        "4a",
        "4b",
        "4c",
        "4d",
        "4e",
        "4f",
        "5",
        "6",
    ]
    assert all(r["text"].startswith(f"# Step {r['step']} of the pen test") for r in chain["roles"])
    assert client().get("/api/mcp-tokens/catalogue").status_code == 401


def test_custom_token_uses_only_its_ticked_tools(db: Session, mcp_http: TestClient) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://perm.example"}).json()["id"]
    t = _new(c, scope="custom", tools=["get_apps", "run_scan"])
    assert t["scope"] == "custom" and t["tools"] == ["get_apps", "run_scan"]
    assert _listed(mcp_http, t["token"]) == {"get_apps", "run_scan"}

    ok, out = _call(mcp_http, t["token"], "get_apps")
    assert ok and out["apps"][0]["id"] == app_id
    ok, started = _call(mcp_http, t["token"], "run_scan", app_id=app_id, checks=["headers"])
    assert ok and started["checks"] == ["headers"]
    # A read tool that wasn't ticked is refused too, with a message that says how to allow it.
    ok, msg = _call(mcp_http, t["token"], "get_issues")
    assert not ok and "isn't allowed to use get_issues" in msg and "Settings → MCP" in msg
    ok, msg = _call(mcp_http, t["token"], "add_app", url="https://x.example")
    assert not ok and "add_app" in msg


@pytest.mark.parametrize("tool", sorted(CALLS))
def test_each_tool_is_refused_unless_ticked(db: Session, mcp_http: TestClient, tool: str) -> None:
    c = _admin()
    others = sorted(perms.ALL_TOOLS - {tool})
    token = _new(c, scope="custom", tools=others)["token"]
    assert tool not in _listed(mcp_http, token)
    ok, msg = _call(mcp_http, token, tool, **CALLS[tool])
    assert not ok and f"isn't allowed to use {tool}" in msg


def test_permissions_change_after_creation_and_apply_at_once(
    db: Session, mcp_http: TestClient
) -> None:
    c = _admin()
    t = _new(c)  # the default is read only
    assert t["scope"] == "read" and set(t["tools"]) == perms.READ_TOOLS
    ok, msg = _call(mcp_http, t["token"], "add_app", url="https://later.example")
    assert not ok and "read-only" in msg

    r = c.patch(
        f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "tools": ["add_app", "get_app"]}
    )
    assert r.status_code == 200 and r.json()["tools"] == ["add_app", "get_app"]
    ok, added = _call(mcp_http, t["token"], "add_app", url="https://later.example")
    assert ok and added["status"] == "pending"  # still waits for the owner's approval
    ok, msg = _call(mcp_http, t["token"], "get_apps")
    assert not ok and "isn't allowed" in msg

    # Unknown or attack-style names are refused; a pick equal to a preset is stored as it.
    bad = c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "tools": ["zap_full"]})
    assert bad.status_code == 422 and "zap_full" in bad.text
    same = c.patch(
        f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "tools": sorted(perms.READ_TOOLS)}
    )
    assert same.json()["scope"] == "read"
    full = c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "full"}).json()
    assert set(full["tools"]) == set(perms.TOOLS)
    events = c.get("/api/events", params={"kind": "mcp_token_changed"}).json()
    assert any("custom (2 allowed)" in e["message"] for e in events)


def test_attack_checks_are_refused_whatever_is_allowed(db: Session, mcp_http: TestClient) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://atk.example"}).json()["id"]
    token = _new(c, scope="full")["token"]
    for check in ("zap_full", "load_test", "api_test", "kev_check"):
        ok, msg = _call(mcp_http, token, "run_scan", app_id=app_id, checks=[check])
        assert not ok and "Unknown checks" in msg, check
    ok, msg = _call(mcp_http, token, "run_zap_full", app_id=app_id)
    assert not ok and "Unknown tool" in msg
    body = {"name": "x", "scope": "custom", "tools": ["load_test"]}
    assert c.post("/api/mcp-tokens", json=body).status_code == 422


def _admin_id(db: Session) -> int:
    return int(db.scalars(select(User.id).where(User.is_admin.is_(True))).one())


def test_tokens_from_before_per_tool_permissions_behave_as_before(
    db: Session, mcp_http: TestClient
) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://old.example"}).json()["id"]
    # Rows as the migration leaves them: the old scope, no tool list.
    for scope in ("read", "full"):
        plain = f"sfm_old_{scope}"
        db.add(
            McpToken(
                name=f"old {scope}",
                token_hash=hash_token(plain),
                prefix=plain[:8],
                created_by=_admin_id(db),  # migration 0026 gives old tokens to the first admin
            )
        )
        db.flush()
        db.query(McpToken).filter_by(name=f"old {scope}").update({"scope": scope})
    db.commit()
    assert _listed(mcp_http, "sfm_old_read") == perms.READ_TOOLS
    assert _listed(mcp_http, "sfm_old_full") == set(perms.TOOLS)
    ok, msg = _call(mcp_http, "sfm_old_read", "run_scan", app_id=app_id)
    assert not ok and "read-only" in msg
    ok, _ = _call(mcp_http, "sfm_old_full", "run_scan", app_id=app_id, checks=["headers"])
    assert ok
    listed = {t["name"]: t for t in c.get("/api/mcp-tokens").json()}
    assert listed["old full"]["scope"] == "full" and listed["old read"]["scope"] == "read"


def test_custom_picks_with_old_names_get_their_replacements(
    db: Session, mcp_http: TestClient
) -> None:
    c = _admin()
    app_id = c.post("/api/apps", json={"url": "https://renamed.example"}).json()["id"]
    plain = "sfm_old_custom"
    db.add(
        McpToken(
            name="old custom",
            token_hash=hash_token(plain),
            prefix=plain[:8],
            created_by=_admin_id(db),
            scope="custom",
            modes=dict.fromkeys(
                ["list_findings", "get_finding", "rescan_finding", "made_up"], "allow"
            ),
        )
    )
    db.commit()
    assert _listed(mcp_http, plain) == {"get_issues", "run_scan"}
    ok, _ = _call(mcp_http, plain, "get_issues", app_id=app_id)
    assert ok
    ok, msg = _call(mcp_http, plain, "update_issues", issue_ids=[1], status="open")
    assert not ok and "isn't allowed" in msg  # a re-check pick never grants changing issues
    row = {t["name"]: t for t in c.get("/api/mcp-tokens").json()}["old custom"]
    assert row["tools"] == ["get_issues", "run_scan"]
    # Saving a pick with old names stores today's names.
    r = c.patch(
        f"/api/mcp-tokens/{row['id']}",
        json={"scope": "custom", "tools": ["list_apps", "set_schedule"]},
    )
    assert r.status_code == 200 and r.json()["tools"] == ["get_apps", "update_app_settings"]
    db.expire_all()
    stored = db.get(McpToken, row["id"]).modes  # type: ignore[union-attr]
    assert {n for n, m in stored.items() if m == "allow"} == {"get_apps", "update_app_settings"}
    assert set(stored) == set(perms.TOOLS)  # every tool in today's names, the rest Block


def _allow(*names: str) -> dict[str, str]:
    return dict.fromkeys(names, "allow")


def test_narrowing_and_scopes() -> None:
    assert perms.oauth_scopes("read", None) == ["read"]
    assert perms.oauth_scopes("careful", None) == ["read", "full"]  # asking counts as more
    assert perms.oauth_scopes("custom", _allow("get_apps")) == ["read"]
    assert perms.oauth_scopes("custom", _allow("get_apps", "run_scan")) == ["read", "full"]
    assert perms.oauth_scopes("custom", _allow("list_apps", "rescan_finding")) == ["read", "full"]
    assert perms.oauth_scopes("custom", {"get_apps": "allow", "add_app": "ask"}) == [
        "read",
        "full",
    ]
    # An OAuth refresh asking for less keeps only the read tools' modes, never all of them.
    scope, modes = perms.narrow_to_read("custom", _allow("get_apps", "run_scan"))
    assert scope == "custom" and perms.allowed_tools(scope, modes) == {"get_apps"}
    scope, modes = perms.narrow_to_read("custom", _allow("list_apps", "rescan_finding"))
    assert perms.tools_with(scope, modes, "allow", "ask") == {"get_apps"}
    assert perms.narrow_to_read("full", None) == ("read", None)
    assert perms.narrow_to_read("careful", None) == ("read", None)
    assert perms.allowed_tools("custom", _allow("get_apps", "made_up")) == {"get_apps"}
    assert perms.allowed_tools("bogus", None) == set()
    assert set(perms.modes_of("bogus", None).values()) == {"block"}
    # An unknown mode in a stored map is Block, never Allow.
    assert perms.modes_of("custom", {"get_apps": "yes"})["get_apps"] == "block"


def test_presets_and_their_modes() -> None:
    read, careful, full = (perms.preset_modes(p) for p in ("read", "careful", "full"))
    for name in perms.TOOLS:
        is_read = name in perms.READ_TOOLS
        assert read[name] == ("allow" if is_read else "block"), name
        assert careful[name] == ("allow" if is_read else "ask"), name
        assert full[name] == "allow", name
    # A custom map equal to a preset is stored as the preset; anything else as the full map.
    assert perms.normalize("custom", careful) == ("careful", None)
    assert perms.normalize("custom", _allow(*perms.READ_TOOLS)) == ("read", None)
    scope, stored = perms.normalize("custom", {**careful, "run_scan": "block"})
    assert scope == "custom" and stored is not None and stored["run_scan"] == "block"
    assert set(stored) == set(perms.TOOLS)
    # Old names merge: the more permissive of two old tools wins (as ticking either did).
    merged = perms.current_modes({"list_findings": "block", "get_finding": "ask"})
    assert merged == {"get_issues": "ask"}
    with pytest.raises(ValueError, match="unknown modes"):
        perms.normalize("custom", {"get_apps": "maybe"})
    with pytest.raises(ValueError, match="allow or block"):
        perms.normalize("custom", {"get_approvals": "ask"})
    assert perms.summary("custom", {"get_apps": "allow", "run_scan": "ask"}) == (
        "custom (1 allowed, 1 ask first)"
    )


def test_the_editor_and_installs_preset_runs_only_the_checks() -> None:
    checks = perms.preset_modes("checks")
    allowed = {n for n, m in checks.items() if m == "allow"}
    assert allowed == {"check_file", "check_package", "check_packages"}
    assert all(m == "block" for n, m in checks.items() if n not in allowed)
    assert perms.allowed_tools("checks", None) == allowed
    assert perms.normalize("checks") == ("checks", None)
    assert perms.normalize("custom", _allow(*allowed)) == ("checks", None)
    assert perms.oauth_scopes("checks", None) == ["read"]
    assert perms.summary("checks", None) == "editor and installs"
    (info,) = [p for p in perms.catalogue()["presets"] if p["id"] == "checks"]
    assert info["label"] == "Editor and installs" and info["modes"] == checks
    # A danger-zone tool is never reachable through it.
    assert not set(perms.DANGER_TOOLS) & set(checks)


def test_modes_through_the_api(db: Session, mcp_http: TestClient) -> None:
    c = _admin()
    t = _new(c, scope="careful")
    assert t["scope"] == "careful"
    assert t["modes"]["get_apps"] == "allow" and t["modes"]["run_scan"] == "ask"
    assert set(t["tools"]) == perms.READ_TOOLS  # only the reads run right away
    # tools/list shows Allow and Ask first tools, never Block ones.
    assert _listed(mcp_http, t["token"]) == set(perms.TOOLS)
    modes = {**t["modes"], "send_test_alert": "block", "get_activity": "block"}
    r = c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "modes": modes})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "custom" and r.json()["modes"]["send_test_alert"] == "block"
    assert _listed(mcp_http, t["token"]) == set(perms.TOOLS) - {"send_test_alert", "get_activity"}
    ok, msg = _call(mcp_http, t["token"], "send_test_alert")
    assert not ok and "isn't allowed to use send_test_alert" in msg
    bad = c.patch(
        f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "modes": {"get_apps": "sometimes"}}
    )
    assert bad.status_code == 422
    cat = c.get("/api/mcp-tokens/catalogue").json()
    assert [p["id"] for p in cat["presets"]] == ["read", "careful", "full", "checks"]
    checker = _new(c, scope="checks")
    assert checker["scope"] == "checks" and set(checker["tools"]) == perms.CHECK_TOOLS
    assert _listed(mcp_http, checker["token"]) == set(perms.CHECK_TOOLS)
    ok, msg = _call(mcp_http, checker["token"], "get_apps")
    assert not ok and "isn't allowed to use get_apps" in msg
    assert cat["presets"][1]["modes"]["add_app"] == "ask"
    tools = {x["name"]: x for g in cat["groups"] for x in g["tools"]}
    assert "max 5 an hour" in tools["run_scan"]["note"]
    assert tools["get_approvals"]["can_ask"] is False and tools["get_apps"]["can_ask"] is True
