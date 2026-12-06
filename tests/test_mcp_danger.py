"""Tests for the MCP danger zone: each of its three permissions is
refused when off (whatever the token's tools allow), works when an admin switched it on, is
refused when the token has no expiry date or has expired, and is logged with the token's name;
only an admin sets the switches, with an expiry of at most 90 days, never on a member's or an
OAuth token; attack-style checks refuse pending and paused apps and apps approved over MCP until
an admin confirms them, and are never scheduled; a saved key is write-only and its value is in
no stored row, event or log line; what stays never over MCP is refused with every switch on; a
token can't change its own permissions or expiry.

Uses: fastapi.testclient, tests.helpers, tests.mcp_helpers, app.models, app.services.
Used by: pytest.
"""

import json
import logging
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import Base, utcnow
from app.models import App, Event, Job, McpApproval, McpToken, Scan, Server, Setting, User
from app.services import limits, schedules
from app.services import mcp_permissions as perms
from app.services.mcp_tokens import hash_token
from app.services.settings import get_setting
from tests.helpers import PASSWORD, client, invite_user
from tests.mcp_helpers import _call, _rpc, _token

ALL = ["manage", "attack", "secrets"]
SECRET = "ghp_DangerZoneLiteral0123456789abcdefXYZ"
# A harmless call per danger-zone tool.
CALLS: dict[str, dict[str, Any]] = {
    "manage_app": {"app_id": 1, "action": "pause"},
    "add_server": {"name": "Box", "host": "box.example.com"},
    "run_attack_check": {"app_id": 1, "check": "zap_full"},
    "set_secret": {"key": "github_token", "value": SECRET},
}


def _danger(
    c: TestClient, token_id: int, danger: list[str], days: int | None = 30, scope: str = "full"
) -> Any:
    body: dict[str, Any] = {"scope": scope, "danger": danger}
    if days is not None:
        body["expires_in_days"] = days
    return c.patch(f"/api/mcp-tokens/{token_id}", json=body)


def _armed(danger: list[str] | None = None) -> tuple[TestClient, str, int]:
    """An admin's full-access token with these danger-zone switches on, expiring in 30 days."""
    c, token, token_id = _token("full")
    r = _danger(c, token_id, ALL if danger is None else danger)
    assert r.status_code == 200, r.text
    return c, token, token_id


def _listed(mcp_http: TestClient, token: str) -> set[str]:
    return {t["name"] for t in _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]}


def _events(db: Session, kind: str) -> list[Event]:
    db.expire_all()
    return list(db.scalars(select(Event).where(Event.kind == kind).order_by(Event.id)))


def _everything_stored(db: Session) -> str:
    """Every row of every table, as text, to search for a value that must not be there."""
    db.expire_all()
    out = []
    for table in Base.metadata.sorted_tables:
        out.extend(repr(tuple(row)) for row in db.execute(select(table)))
    found = "\n".join(out)
    # The search itself works: it sees what is stored (the token's name, the key's name).
    assert len(Base.metadata.sorted_tables) > 20 and "Claude Code" in found
    return found


# --- the catalogue and who sets the switches --------------------------------------------------


def test_catalogue_has_the_danger_zone_and_three_hard_nevers(db: Session) -> None:
    c, _, _ = _token("read")
    cat = c.get("/api/mcp-tokens/catalogue").json()
    assert [d["id"] for d in cat["danger"]] == ALL
    assert all(d["text"] and d["tools"] for d in cat["danger"])
    assert cat["danger_max_days"] == 90 and cat["danger_default_days"] == 30
    assert len(cat["never"]) == 3
    assert not any("ZAP" in line or "pause" in line for line in cat["never"])
    # No danger-zone tool is a catalogue tool: no mode, preset or Ask first reaches one.
    assert not set(perms.DANGER_TOOLS) & set(perms.TOOLS)
    with pytest.raises(ValueError, match="never run over MCP"):
        perms.normalize("custom", {"set_secret": "allow"})


def test_switches_are_off_by_default_and_need_an_expiry(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _token("full")
    row = c.get("/api/mcp-tokens").json()[0]
    assert row["danger"] == [] and row["expires_at"] is None

    r = _danger(c, token_id, ["manage"], days=None)  # the token never expires
    assert r.status_code == 422 and "expiry date" in r.text
    assert _danger(c, token_id, ["manage"], days=91).status_code == 422
    assert _danger(c, token_id, ["manage"], days=0).status_code == 422
    assert _danger(c, token_id, ["made_up"]).status_code == 422
    assert c.get("/api/mcp-tokens").json()[0]["danger"] == []  # nothing stuck

    r = _danger(c, token_id, ["manage", "secrets"])
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["danger"] == ["manage", "secrets"] and out["danger_block"] == ""
    left = db.get(McpToken, token_id).expires_at - utcnow()  # type: ignore[union-attr]
    assert timedelta(days=29) < left <= timedelta(days=30)
    assert _listed(mcp_http, token) == set(perms.TOOLS) | {"manage_app", "add_server", "set_secret"}
    logged = [e.message for e in _events(db, "mcp_token_changed")]
    assert any(
        "danger zone set to: manage apps and servers, set keys and channel secrets; expires" in m
        for m in logged
    )

    # A change that leaves `danger` out keeps the switches; switching them off needs no expiry.
    assert c.patch(f"/api/mcp-tokens/{token_id}", json={"scope": "read"}).json()["danger"] == [
        "manage",
        "secrets",
    ]
    assert _danger(c, token_id, [], days=None).json()["danger"] == []
    assert _listed(mcp_http, token) == set(perms.TOOLS)
    # An expiry alone isn't set here.
    assert _danger(c, token_id, [], days=10).status_code == 422


def test_a_far_expiry_must_be_shortened(db: Session) -> None:
    c, _, _ = _token("read")
    far = c.post("/api/mcp-tokens", json={"name": "Year", "expires_in_days": 365}).json()
    assert _danger(c, far["id"], ["attack"], days=None).status_code == 422
    assert _danger(c, far["id"], ["attack"], days=90).status_code == 200
    near = c.post("/api/mcp-tokens", json={"name": "Month", "expires_in_days": 30}).json()
    assert _danger(c, near["id"], ["attack"], days=None).status_code == 200  # its date will do


def test_only_an_admin_sets_them_and_only_on_an_admins_own_made_token(
    db: Session, mcp_http: TestClient
) -> None:
    c, _, _ = _token("read")
    member, _ = invite_user(c)
    mine = member.post("/api/mcp-tokens", json={"name": "Member's", "scope": "full"}).json()
    r = _danger(member, mine["id"], ["manage"])
    assert r.status_code == 403 and "Only an admin" in r.text
    r = _danger(c, mine["id"], ["manage"])  # an admin can't give a member's token one either
    assert r.status_code == 422 and "belongs to a member" in r.text
    ok, msg = _call(mcp_http, mine["token"], "manage_app", app_id=1, action="pause")
    assert not ok and "danger-zone permission" in msg

    admin_id = db.scalars(select(User.id).where(User.is_admin.is_(True))).one()
    db.add(
        McpToken(
            name="Claude (OAuth)",
            token_hash=hash_token("sfm_oauth_danger"),
            prefix="sfm_oaut",
            scope="full",
            created_by=admin_id,
            oauth_client_id="client-1",
            expires_at=utcnow() + timedelta(hours=1),
            refresh_expires_at=utcnow() + timedelta(days=90),
        )
    )
    db.commit()
    oauth_id = db.scalars(select(McpToken.id).where(McpToken.name == "Claude (OAuth)")).one()
    r = _danger(c, oauth_id, ["secrets"])
    assert r.status_code == 422 and "OAuth" in r.text

    # A token that stopped working isn't brought back by giving it a new date.
    old = c.post("/api/mcp-tokens", json={"name": "Old", "expires_in_days": 30}).json()
    db.get(McpToken, old["id"]).expires_at = utcnow() - timedelta(minutes=1)  # type: ignore[union-attr]
    db.commit()
    assert _danger(c, old["id"], ["manage"], days=30).status_code == 409


def test_a_demoted_persons_switches_stop_counting(db: Session, mcp_http: TestClient) -> None:
    c, _, _ = _token("read")
    second, _ = invite_user(c, "second@example.com", is_admin=True)
    theirs = second.post("/api/mcp-tokens", json={"name": "Second's", "scope": "full"}).json()
    assert _danger(second, theirs["id"], ["manage"]).status_code == 200
    assert "manage_app" in _listed(mcp_http, theirs["token"])
    user_id = db.scalars(select(User.id).where(User.email == "second@example.com")).one()
    assert c.patch(f"/api/auth/users/{user_id}", json={"is_admin": False}).status_code == 200
    assert "manage_app" not in _listed(mcp_http, theirs["token"])
    ok, msg = _call(mcp_http, theirs["token"], "manage_app", app_id=1, action="pause")
    assert not ok and "belongs to a member" in msg
    row = next(t for t in c.get("/api/mcp-tokens").json() if t["id"] == theirs["id"])
    assert row["danger"] == ["manage"] and "member" in row["danger_block"]


# --- off, no expiry, expired ------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(CALLS))
def test_each_danger_tool_is_refused_when_its_switch_is_off(
    db: Session, mcp_http: TestClient, tool: str
) -> None:
    c, token, token_id = _token("full")  # full access is every tool, and no danger zone
    c.post("/api/apps", json={"url": "https://off.example"})
    assert tool not in _listed(mcp_http, token)
    ok, msg = _call(mcp_http, token, tool, **CALLS[tool])
    assert not ok and "danger-zone permission" in msg and "Only an admin" in msg
    assert SECRET not in msg
    # The other two switches on don't open this one.
    others = [d for d in ALL if d != perms.DANGER_TOOLS[tool]]
    assert _danger(c, token_id, others).status_code == 200
    assert tool not in _listed(mcp_http, token)
    ok, msg = _call(mcp_http, token, tool, **CALLS[tool])
    assert not ok and "danger-zone permission" in msg
    db.expire_all()
    assert db.scalar(select(Setting).where(Setting.key == "github_token")) is None
    assert db.scalar(select(Server).where(Server.host == "box.example.com")) is None
    assert db.scalar(select(Scan.id).limit(1)) is None
    assert db.scalars(select(App.status)).one() == "active"


@pytest.mark.parametrize("tool", sorted(CALLS))
def test_each_danger_tool_is_refused_without_an_expiry_or_once_expired(
    db: Session, mcp_http: TestClient, tool: str
) -> None:
    c, token, token_id = _armed()
    c.post("/api/apps", json={"url": "https://expiry.example"})
    row = db.get(McpToken, token_id)
    assert row is not None
    row.expires_at = None  # as if the date were lost: the switches are still stored
    db.commit()
    assert tool not in _listed(mcp_http, token)
    ok, msg = _call(mcp_http, token, tool, **CALLS[tool])
    assert not ok and "no expiry date" in msg and SECRET not in msg
    shown = next(t for t in c.get("/api/mcp-tokens").json() if t["id"] == token_id)
    assert shown["danger"] == ALL and "no expiry date" in shown["danger_block"]

    row.expires_at = utcnow() - timedelta(seconds=5)
    db.commit()
    r = _rpc(mcp_http, token, "tools/call", {"name": tool, "arguments": CALLS[tool]})
    assert r.status_code == 401  # an expired token is refused everywhere
    assert _rpc(mcp_http, token, "tools/list", {}).status_code == 401
    db.expire_all()
    assert db.scalar(select(Setting).where(Setting.key == "github_token")) is None
    assert db.scalar(select(Server).where(Server.host == "box.example.com")) is None
    assert db.scalar(select(Scan.id).limit(1)) is None


# --- manage apps and servers ------------------------------------------------------------------


def test_manage_app_approves_pauses_resumes_and_deletes(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _armed(["manage"])
    ok, added = _call(mcp_http, token, "add_app", url="https://managed.example")
    assert ok and added["status"] == "pending"  # still waits, with the switch on too
    app_id = added["app_id"]

    ok, msg = _call(mcp_http, token, "manage_app", app_id=app_id, action="pause")
    assert not ok and "only an active app can be paused" in msg
    ok, out = _call(mcp_http, token, "manage_app", app_id=app_id, action="approve")
    assert ok and out["status"] == "active" and "confirm" in out["note"]
    db.expire_all()
    app = db.get(App, app_id)
    assert app is not None and app.approved_via == "mcp" and app.approved_token_id == token_id
    ok, msg = _call(mcp_http, token, "manage_app", app_id=app_id, action="approve")
    assert not ok and "not pending" in msg

    ok, out = _call(mcp_http, token, "manage_app", app_id=app_id, action="pause")
    assert ok and out["status"] == "paused"
    ok, out = _call(mcp_http, token, "manage_app", app_id=app_id, action="resume")
    assert ok and out["status"] == "active"
    ok, msg = _call(mcp_http, token, "manage_app", app_id=app_id, action="resume")
    assert not ok and "only a paused app" in msg

    ok, out = _call(mcp_http, token, "manage_app", app_id=app_id, action="delete")
    assert ok and out["status"] == "in_trash" and "30 days" in out["note"]
    ok, apps = _call(mcp_http, token, "get_apps")
    assert ok and apps["apps"] == []
    trash = c.get("/api/trash").json()  # as a delete in the dashboard: restorable
    assert [t["id"] for t in trash] == [app_id]
    assert c.post(f"/api/trash/app/{app_id}/restore").status_code == 204
    ok, apps = _call(mcp_http, token, "get_apps")
    assert ok and [a["id"] for a in apps["apps"]] == [app_id]

    # Strict about the target: an id that exists, an action it knows, never an address.
    ok, msg = _call(mcp_http, token, "manage_app", app_id=999999, action="delete")
    assert not ok and "No app with id 999999" in msg
    ok, msg = _call(mcp_http, token, "manage_app", app_id=app_id, action="archive")
    assert not ok
    ok, msg = _call(mcp_http, token, "manage_app", app_id="https://managed.example", action="pause")
    assert not ok

    for kind, word in [
        ("app_approved", "approved"),
        ("app_paused", "paused"),
        ("app_resumed", "resumed"),
        ("app_trashed", "moved to Trash"),
    ]:
        ev = next(e for e in _events(db, kind) if e.actor == "mcp")
        assert "managed.example" in ev.message and word in ev.message
        assert "Claude Code" in ev.message and "danger zone" in ev.message
        assert ev.data == {"token_id": token_id, "danger": "manage", "target": f"app {app_id}"}
        assert ev.app_id == app_id


def test_add_server_goes_through_the_dashboards_checks(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _armed(["manage"])
    ok, out = _call(mcp_http, token, "add_server", name="Web 1", host="https://Web1.Example.com/")
    assert ok and out["host"] == "web1.example.com"
    assert [s["host"] for s in c.get("/api/servers").json() if not s["is_local"]] == [
        "web1.example.com"
    ]
    ok, msg = _call(mcp_http, token, "add_server", name="Again", host="web1.example.com")
    assert not ok and "already added" in msg
    for host in ("127.0.0.1", "localhost", "10.0.0.8", "user:pw@web2.example.com"):
        ok, msg = _call(mcp_http, token, "add_server", name="Inside", host=host)
        assert not ok and "Can't add this server" in msg, host
    ev = next(e for e in _events(db, "server_added") if e.actor == "mcp")
    assert "Web 1 (web1.example.com)" in ev.message and "Claude Code" in ev.message
    assert ev.data["danger"] == "manage" and ev.data["token_id"] == token_id
    assert "web1.example.com" in ev.data["target"]


def test_manage_actions_are_capped_an_hour(db: Session, mcp_http: TestClient) -> None:
    from app.services.mcp_danger import PER_HOUR

    c, token, _ = _armed(["manage"])
    app_id = c.post("/api/apps", json={"url": "https://capped.example"}).json()["id"]
    for i in range(PER_HOUR["manage"]):
        action = "pause" if i % 2 == 0 else "resume"
        ok, _ = _call(mcp_http, token, "manage_app", app_id=app_id, action=action)
        assert ok, i
    ok, msg = _call(mcp_http, token, "manage_app", app_id=app_id, action="pause")
    assert not ok and "in the last hour" in msg
    ok, msg = _call(mcp_http, token, "add_server", name="Late", host="late.example.com")
    assert not ok and "in the last hour" in msg


# --- attack-style checks ----------------------------------------------------------------------


def test_attack_check_starts_once_on_an_app_approved_in_the_dashboard(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, token_id = _armed(["attack"])
    app_id = c.post("/api/apps", json={"url": "https://attack.example"}).json()["id"]
    before = db.get(App, app_id).schedule_hours  # type: ignore[union-attr]
    ok, out = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="zap_full")
    assert ok, out
    assert out["status"] == "queued" and out["check"] == "zap_full"
    assert "only point it at systems you own or are clearly authorized to test" in out["warning"]

    db.expire_all()
    scan = db.get(Scan, out["scan_id"])
    assert scan is not None and scan.trigger == "mcp" and scan.app_id == app_id
    jobs = list(db.scalars(select(Job).where(Job.scan_id == scan.id)))
    assert [j.kind for j in jobs] == ["zap_full"] and jobs[0].heavy  # waits its turn in the queue
    ev = next(e for e in _events(db, "scan_started") if e.actor == "mcp")
    assert "attack.example" in ev.message and "Claude Code" in ev.message
    assert ev.data["danger"] == "attack" and ev.data["target"] == f"app {app_id}"
    assert ev.data["token_id"] == token_id and ev.data["checks"] == ["zap_full"]

    # Never scheduled: one scan now, the app's schedule untouched, no timer for it, and the tool
    # takes nothing but the app and the check.
    assert db.get(App, app_id).schedule_hours == before  # type: ignore[union-attr]
    assert db.scalar(select(Scan.id).where(Scan.id != scan.id)) is None
    with pytest.raises(schedules.ManualOnly):
        schedules.save(db, "zap_full", 60)
    tools = _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "run_attack_check")["inputSchema"]
    assert set(schema["properties"]) == {"app_id", "check"}

    # Still not a check run_scan starts, and only attack-style checks start here.
    ok, msg = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["zap_full"])
    assert not ok and "Unknown checks" in msg
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="headers")
    assert not ok and "isn't an attack-style check" in msg
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=999999, check="zap_full")
    assert not ok and "No app with id 999999" in msg

    from app.services.mcp_danger import PER_HOUR

    assert PER_HOUR["attack"] == 2
    ok, _ = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="load_test")
    assert ok
    # The exploited-holes check stays in the dashboard (its Nuclei tag is approved for the manual
    # path only), whatever the token holds.
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="kev_check")
    assert not ok and "isn't an attack-style check" in msg
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="api_test")
    assert not ok and "in the last hour" in msg


def test_attack_check_refuses_apps_that_arent_approved_in_the_dashboard(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, _ = _armed()  # every switch on
    run = lambda app_id: _call(  # noqa: E731
        mcp_http, token, "run_attack_check", app_id=app_id, check="zap_full"
    )
    # Pending (added over MCP, approved by no one).
    ok, added = _call(mcp_http, token, "add_app", url="https://pending.example")
    assert ok
    pending_id = added["app_id"]
    ok, msg = run(pending_id)
    assert not ok and "app is pending" in msg

    # Approved over MCP by this very token: look-only scans start, attack checks don't.
    ok, _ = _call(mcp_http, token, "manage_app", app_id=pending_id, action="approve")
    assert ok
    ok, started = _call(mcp_http, token, "run_scan", app_id=pending_id, checks=["headers"])
    assert ok
    ok, msg = run(pending_id)
    assert not ok and "approved over MCP" in msg and "confirm" in msg
    # Pausing and resuming it over MCP doesn't launder the approval.
    _call(mcp_http, token, "manage_app", app_id=pending_id, action="pause")
    _call(mcp_http, token, "manage_app", app_id=pending_id, action="resume")
    ok, msg = run(pending_id)
    assert not ok and "approved over MCP" in msg

    # An admin sees it in the dashboard and confirms it there; then it counts.
    waiting = c.get("/api/mcp-approvals").json()["mcp_approved_apps"]
    assert [(a["id"], a["token_name"]) for a in waiting] == [(pending_id, "Claude Code")]
    fresh = client()
    assert fresh.post(f"/api/mcp-approvals/apps/{pending_id}/confirm").status_code == 401
    assert c.post(f"/api/mcp-approvals/apps/{pending_id}/confirm").status_code == 204
    assert c.post(f"/api/mcp-approvals/apps/{pending_id}/confirm").status_code == 409
    assert c.get("/api/mcp-approvals").json()["mcp_approved_apps"] == []
    ok, out = run(pending_id)
    assert ok and out["status"] == "queued"

    # Paused.
    paused_id = c.post("/api/apps", json={"url": "https://paused.example"}).json()["id"]
    assert c.post(f"/api/apps/{paused_id}/pause").status_code == 200
    ok, msg = run(paused_id)
    assert not ok and "app is paused" in msg

    # Added over MCP and approved in the dashboard: counts, and the approval is recorded.
    _, other, _ = _token_full_more(c)
    ok, added = _call(mcp_http, other, "add_app", url="https://dash-approved.example")
    assert ok
    assert c.post(f"/api/apps/{added['app_id']}/approve").status_code == 200
    db.expire_all()
    assert db.get(App, added["app_id"]).approved_via == "dashboard"  # type: ignore[union-attr]
    ok, out = run(added["app_id"])
    assert ok and out["status"] == "queued"

    # In Trash: gone for every tool.
    assert c.delete(f"/api/apps/{paused_id}").status_code == 204
    ok, msg = run(paused_id)
    assert not ok and "No app with id" in msg


def _token_full_more(c: TestClient) -> tuple[TestClient, str, int]:
    r = c.post("/api/mcp-tokens", json={"name": "Second", "scope": "full"})
    assert r.status_code == 201
    return c, r.json()["token"], r.json()["id"]


def test_attack_check_refuses_a_preview_added_over_mcp(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _armed()
    app_id = c.post("/api/apps", json={"url": "https://parent.example"}).json()["id"]
    r = c.patch(f"/api/apps/{app_id}", json={"preview_patterns": ["shop-*.vercel.app"]})
    assert r.status_code == 200, r.text
    ok, out = _call(
        mcp_http,
        token,
        "run_scan",
        app_id=app_id,
        checks=["headers"],
        preview_url="https://shop-pr-7.vercel.app",
    )
    assert ok and out["preview_status"] == "active"  # the pattern lets a look-only scan start
    ok, msg = _call(
        mcp_http, token, "run_attack_check", app_id=out["preview_app_id"], check="zap_full"
    )
    assert not ok and "added over MCP and never approved in the dashboard" in msg


def test_attack_check_asks_the_plan_limits(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _armed(["attack"])
    app_id = c.post("/api/apps", json={"url": "https://plan.example"}).json()["id"]
    limits.put(db, limits.Limits(attack_checks=False))
    db.commit()
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="zap_full")
    assert not ok and "not part of this plan" in msg
    limits.put(db, limits.Limits(reports_per_day=1))
    db.commit()
    ok, _ = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="zap_full")
    assert ok
    ok, msg = _call(mcp_http, token, "run_attack_check", app_id=app_id, check="load_test")
    assert not ok and "1 report a day" in msg


# --- keys, write-only -------------------------------------------------------------------------


def test_set_secret_is_write_only_and_its_value_is_stored_nowhere_in_the_clear(
    db: Session, mcp_http: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    c, token, token_id = _armed(["secrets"])
    caplog.set_level(logging.DEBUG)
    ok, out = _call(mcp_http, token, "set_secret", key="github_token", value=f"  {SECRET} ")
    assert ok and out == {
        "key": "github_token",
        "status": "set",
        "note": "Saved encrypted. Its value can't be read back over MCP.",
    }
    ok, hook = _call(
        mcp_http, token, "set_secret", key="slack_webhook_url", value=f"https://hooks.x/{SECRET}"
    )
    assert ok and hook["status"] == "set"

    db.expire_all()
    assert get_setting(db, "github_token") == SECRET  # saved as the dashboard saves it: trimmed
    row = db.get(Setting, "github_token")
    assert row is not None and row.is_secret and SECRET not in row.value
    assert SECRET not in _everything_stored(db)  # no row, event or kept request has it
    assert SECRET not in caplog.text
    assert db.scalar(select(McpApproval.id).limit(1)) is None

    # The dashboard and every MCP read say only that it is set.
    state = c.get("/api/settings").json()
    assert state["secrets_set"]["github_token"] is True and SECRET not in json.dumps(state)
    for tool, args in [
        ("get_alerts", {}),
        ("get_alerts", {"include": ["settings", "integrations"]}),
        ("get_activity", {}),
        ("get_approvals", {}),
        ("get_apps", {}),
        ("get_servers", {}),
    ]:
        ok, read = _call(mcp_http, token, tool, **args)
        assert SECRET not in json.dumps(read), tool

    ev = [e for e in _events(db, "settings_changed") if e.actor == "mcp"]
    assert [e.data["target"] for e in ev] == ["github_token", "slack_webhook_url"]
    assert "Key github_token set over MCP (Claude Code" in ev[0].message
    assert ev[0].data == {"token_id": token_id, "danger": "secrets", "target": "github_token"}


def test_set_secret_refusals_never_repeat_the_value(
    db: Session, mcp_http: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    c, token, _ = _armed(["secrets"])
    caplog.set_level(logging.DEBUG)
    said = []
    for args in [
        {"key": "smtp_host", "value": SECRET},  # a plain setting: dashboard only
        {"key": "oidc_client_secret", "value": SECRET},  # sign-in: never over MCP
        {"key": "made_up", "value": SECRET},
        {"key": "github_token", "value": SECRET * 200},  # too long
        {"key": "github_token", "value": [SECRET]},  # the wrong type
        {"key": "github_token", "value": {"token": SECRET}},
        {"key": ["github_token"], "value": SECRET},
        {"key": "github_token", "value": SECRET, "extra": SECRET},
        {"value": SECRET},
        {"key": "github_token", "value": "   "},  # clearing is the dashboard's
        {"key": "github_token", "value": PASSWORD},  # the admin's own login password
    ]:
        r = _rpc(mcp_http, token, "tools/call", {"name": "set_secret", "arguments": args})
        assert r.status_code == 200
        body = r.text
        said.append(body)
        if "extra" not in args:
            assert r.json()["result"].get("isError") is True, args
        assert SECRET not in body and PASSWORD not in body, args
    assert any("isn't a key set_secret can save" in s for s in said)
    assert any("login password" in s for s in said)
    assert any("Clearing a key is done in the dashboard" in s for s in said)
    assert SECRET not in caplog.text and PASSWORD not in caplog.text
    stored = _everything_stored(db)
    assert SECRET not in stored and PASSWORD not in stored
    db.expire_all()
    assert db.get(Setting, "smtp_host") is None and db.get(Setting, "oidc_client_secret") is None


def test_set_secret_is_capped_an_hour(db: Session, mcp_http: TestClient) -> None:
    from app.services.mcp_danger import PER_HOUR

    _, token, _ = _armed(["secrets"])
    for i in range(PER_HOUR["secrets"]):
        ok, _ = _call(mcp_http, token, "set_secret", key="ntfy_url", value=f"https://n.x/t{i}")
        assert ok, i
    ok, msg = _call(mcp_http, token, "set_secret", key="ntfy_url", value="https://n.x/more")
    assert not ok and "in the last hour" in msg


# --- never over MCP, whatever the token holds --------------------------------------------------


def test_hard_nevers_are_refused_with_every_switch_on(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _armed()
    assert _call(mcp_http, token, "set_secret", key="github_token", value=SECRET)[0]
    # Exactly the catalogue's tools and the danger zone's: nothing else exists to call.
    assert _listed(mcp_http, token) == set(perms.TOOLS) | set(perms.DANGER_TOOLS)

    # Approving an Ask first request: its own, or another token's.
    careful = c.post("/api/mcp-tokens", json={"name": "Careful", "scope": "careful"}).json()
    ok, waiting = _call(mcp_http, careful["token"], "add_app", url="https://asked.example")
    assert ok and waiting["status"] == "waiting_for_approval"
    approval_id = waiting["approval_id"]
    assert _danger(c, careful["id"], ALL, scope="careful").status_code == 200  # all on, still no
    for bearer in (token, careful["token"]):
        for name in ("approve_request", "approve_approval", "answer_approval", "update_approvals"):
            ok, msg = _call(mcp_http, bearer, name, approval_id=approval_id, approve=True)
            assert not ok and "Unknown tool" in msg, name
        ok, msg = _call(mcp_http, bearer, "manage_app", app_id=approval_id, action="approve")
        assert not ok  # an app's id, never a request's
        ok, seen = _call(mcp_http, bearer, "get_approvals", approval_id=approval_id)
        assert (ok and seen["status"] == "pending") or "No approval request" in str(seen)
        h = {"Authorization": f"Bearer {bearer}"}
        fresh = client()
        assert fresh.post(f"/api/mcp-approvals/{approval_id}/approve", headers=h).status_code == 401
        assert fresh.get("/api/mcp-approvals", headers=h).status_code == 401
    db.expire_all()
    assert db.get(McpApproval, approval_id).status == "pending"  # type: ignore[union-attr]

    # Reading keys or channel secrets.
    h = {"Authorization": f"Bearer {token}"}
    fresh = client()
    for name in ("get_secret", "read_secret", "get_settings", "reveal_secret", "get_key"):
        ok, msg = _call(mcp_http, token, name, key="github_token")
        assert not ok and "Unknown tool" in msg and SECRET not in msg, name
    assert fresh.get("/api/settings", headers=h).status_code == 401
    r = fresh.post("/api/settings/secrets/github_token/reveal", headers=h, json={"code": "123456"})
    assert r.status_code == 401 and SECRET not in r.text
    ok, alerts = _call(mcp_http, token, "get_alerts", include=["settings", "integrations"])
    assert ok and SECRET not in json.dumps(alerts)

    # Users, invites, sign-in, two-factor, sessions and MCP tokens.
    for name in (
        "list_users",
        "invite_user",
        "create_invite",
        "update_user",
        "delete_user",
        "reset_two_factor",
        "list_sessions",
        "end_session",
        "create_token",
        "update_token",
        "list_tokens",
        "revoke_token",
        "set_sign_in",
    ):
        ok, msg = _call(mcp_http, token, name)
        assert not ok and "Unknown tool" in msg, name
    for method, path, body in [
        ("get", "/api/auth/users", None),
        ("patch", "/api/auth/users/1", {"is_admin": True}),
        ("delete", "/api/auth/users/1", None),
        ("post", "/api/auth/invites", {"is_admin": True}),
        ("get", "/api/auth/invites", None),
        ("get", "/api/auth/sessions", None),
        ("post", "/api/auth/sessions/end-others", None),
        ("post", "/api/auth/recovery-codes", {"code": "123456"}),
        ("get", "/api/auth/me", None),
        ("get", "/api/mcp-tokens", None),
        ("post", "/api/mcp-tokens", {"name": "More", "scope": "full"}),
        ("delete", f"/api/mcp-tokens/{token_id}", None),
        ("put", "/api/mcp-tokens/defaults", {"scope": "full"}),
        ("put", "/api/settings", {"github_token": "x"}),
    ]:
        r = fresh.request(method, path, headers=h, json=body)
        assert r.status_code == 401, (method, path, r.status_code)
    # Sign-in secrets aren't keys set_secret saves.
    for key in ("oidc_client_secret", "password", "totp_secret", "session_secret", "mcp_token"):
        ok, msg = _call(mcp_http, token, "set_secret", key=key, value="x" * 20)
        assert not ok and "isn't a key set_secret can save" in msg, key
    db.expire_all()
    assert db.scalar(select(User.id).where(User.email != "admin@example.com")) is None
    assert len(list(db.scalars(select(McpToken.id)))) == 2


def test_a_token_cant_change_its_own_permissions_or_expiry(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, token_id = _token("full")
    assert _danger(c, token_id, ["manage"], days=5).status_code == 200
    db.expire_all()
    row = db.get(McpToken, token_id)
    assert row is not None
    before = (row.scope, row.modes, list(row.danger), row.expires_at)

    h = {"Authorization": f"Bearer {token}"}
    fresh = client()
    for body in (
        {"scope": "full", "danger": ALL, "expires_in_days": 90},
        {"scope": "full", "expires_in_days": 90},
        {"scope": "full", "danger": []},
    ):
        assert fresh.patch(f"/api/mcp-tokens/{token_id}", headers=h, json=body).status_code == 401
    # No tool takes a permission, a switch or an expiry.
    tools = _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    for tool in tools:
        props = set(tool["inputSchema"].get("properties", {}))
        assert not props & {"danger", "expires_in_days", "expires_at", "scope", "modes", "token"}
    for name in ("set_permissions", "update_token", "set_danger", "extend_token", "set_expiry"):
        ok, msg = _call(mcp_http, token, name, danger=ALL, expires_in_days=90)
        assert not ok and "Unknown tool" in msg, name
    # Not through the keys it may... not set either: it holds no "secrets" switch.
    ok, msg = _call(mcp_http, token, "set_secret", key="github_token", value="x" * 20)
    assert not ok and "danger-zone permission" in msg
    # And a danger-zone tool is never an Ask first request waiting for a yes.
    assert db.scalar(select(McpApproval.id).limit(1)) is None

    db.expire_all()
    row = db.get(McpToken, token_id)
    assert row is not None
    assert (row.scope, row.modes, list(row.danger), row.expires_at) == before
