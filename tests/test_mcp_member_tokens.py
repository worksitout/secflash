"""Tests for MCP tokens capped by their person: a member makes and manages their own tokens (an
admin sees everyone's); a member's token never runs admin-only tools whatever its modes allow (not
listed, refused on every call, the admin-only part of update_alerts refused); demoting the person
caps their tokens at once and removing them revokes their tokens; an Ask first call approved by an
admin still runs with the token person's limits, and only an admin may answer.

Uses: fastapi.testclient, the shared mcp_http fixture, tests.helpers, tests.mcp_helpers.
Used by: pytest.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import McpApproval, Scan, User
from app.services import mcp_permissions as perms
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _rpc


def _listed(mcp_http: TestClient, token: str) -> set[str]:
    r = _rpc(mcp_http, token, "tools/list", {})
    return {t["name"] for t in r.json()["result"]["tools"]}


def _setup() -> tuple[TestClient, TestClient, int]:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app_id = admin.post("/api/apps", json={"url": "https://capped.example"}).json()["id"]
    return admin, member, app_id


def test_member_token_never_runs_admin_tools(db: Session, mcp_http: TestClient) -> None:
    admin, member, app_id = _setup()
    r = member.post("/api/mcp-tokens", json={"name": "Mine", "scope": "full"})
    assert r.status_code == 201, r.text
    t = r.json()
    assert t["capped"] == sorted(perms.ADMIN_TOOLS)
    token = t["token"]

    listed = _listed(mcp_http, token)
    assert "run_scan" in listed and not (listed & perms.ADMIN_TOOLS)
    ok, msg = _call(mcp_http, token, "update_app_settings", app_id=app_id, schedule="daily")
    assert not ok and "belongs to a member" in msg
    # GitHub issues (opening issues in the app's repo) are admin-only App settings too.
    ok, msg = _call(mcp_http, token, "update_app_settings", app_id=app_id, github_issues=True)
    assert not ok and "belongs to a member" in msg
    ok, msg = _call(mcp_http, token, "send_test_alert")
    assert not ok and "admins only" in msg
    ok, msg = _call(mcp_http, token, "update_alerts", turn_off=["new_script"])
    assert not ok and "admins only" in msg
    ok, _ = _call(mcp_http, token, "update_alerts", mark_all_seen=True)
    assert ok  # marking seen is open to members

    # What a member may do runs, as them.
    ok, out = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    assert ok, out
    member_id = db.scalars(select(User.id).where(User.email == "member@example.com")).one()
    scan = db.scalar(select(Scan).where(Scan.app_id == app_id))
    assert scan is not None and scan.started_by == member_id

    # An admin's full token runs them.
    full = admin.post("/api/mcp-tokens", json={"name": "Admin's", "scope": "full"}).json()
    assert full["capped"] == []
    ok, out = _call(mcp_http, full["token"], "update_app_settings", app_id=app_id, schedule="daily")
    assert ok, out
    assert out["github_issues"]["enabled"] is False
    # An admin's token may set GitHub issues, but they still need a linked private repo.
    ok, msg = _call(
        mcp_http, full["token"], "update_app_settings", app_id=app_id, github_issues=True
    )
    assert not ok and "Link a GitHub repo first" in msg
    ok, out = _call(mcp_http, full["token"], "get_app", app_id=app_id)
    assert ok and out["github_issues"]["enabled"] is False


def test_members_manage_their_own_tokens_admins_all(db: Session) -> None:
    admin, member, _ = _setup()
    mine = member.post("/api/mcp-tokens", json={"name": "Mine"}).json()
    theirs = admin.post("/api/mcp-tokens", json={"name": "Admin's"}).json()
    assert [t["name"] for t in member.get("/api/mcp-tokens").json()] == ["Mine"]
    everyone = {t["name"]: t for t in admin.get("/api/mcp-tokens").json()}
    assert "@" not in everyone["Mine"]["created_by_name"]
    assert everyone["Mine"]["created_by_name"].startswith("User ")
    assert set(everyone) == {"Mine", "Admin's"}
    # Someone else's token looks missing to a member; an admin manages any.
    assert member.delete(f"/api/mcp-tokens/{theirs['id']}").status_code == 404
    r = member.patch(f"/api/mcp-tokens/{theirs['id']}", json={"scope": "full"})
    assert r.status_code == 404
    assert member.patch(f"/api/mcp-tokens/{mine['id']}", json={"scope": "full"}).status_code == 200
    assert admin.delete(f"/api/mcp-tokens/{mine['id']}").status_code == 204
    assert member.get("/api/mcp-tokens/catalogue").json()["admin_tools"] == sorted(
        perms.ADMIN_TOOLS
    )


def test_demoting_caps_and_removing_revokes(db: Session, mcp_http: TestClient) -> None:
    admin, member, app_id = _setup()
    second, _ = invite_user(admin, "second@example.com", is_admin=True)
    token = second.post("/api/mcp-tokens", json={"name": "S", "scope": "full"}).json()["token"]
    sid = second.get("/api/auth/me").json()["id"]
    assert "update_app_settings" in _listed(mcp_http, token)
    # Made a member: the same token is capped from its next call.
    assert admin.patch(f"/api/auth/users/{sid}", json={"is_admin": False}).status_code == 200
    assert "update_app_settings" not in _listed(mcp_http, token)
    ok, msg = _call(mcp_http, token, "update_app_settings", app_id=app_id, schedule="daily")
    assert not ok and "belongs to a member" in msg
    # Removed: the token stops working at once.
    assert admin.delete(f"/api/auth/users/{sid}").status_code == 204
    assert _rpc(mcp_http, token, "tools/list", {}).status_code == 401


def test_approved_call_keeps_the_token_persons_limits(db: Session, mcp_http: TestClient) -> None:
    admin, member, app_id = _setup()
    second, _ = invite_user(admin, "second@example.com", is_admin=True)
    careful = second.post("/api/mcp-tokens", json={"name": "C", "scope": "careful"}).json()
    ok, out = _call(
        mcp_http, careful["token"], "update_app_settings", app_id=app_id, schedule="daily"
    )
    assert ok and out["status"] == "waiting_for_approval"
    approval_id = out["approval_id"]
    # Only an admin answers.
    assert member.post(f"/api/mcp-approvals/{approval_id}/approve").status_code == 403
    # Its person is made a member before an admin approves: the call doesn't run.
    sid = second.get("/api/auth/me").json()["id"]
    assert admin.patch(f"/api/auth/users/{sid}", json={"is_admin": False}).status_code == 200
    r = admin.post(f"/api/mcp-approvals/{approval_id}/approve")
    assert r.status_code == 200 and r.json()["status"] == "failed"
    assert "belongs to a member" in r.json()["error"]
    row = db.get(McpApproval, approval_id)
    assert row is not None and row.status == "failed"

    # A member's Ask first scan, approved by the admin, runs as the member.
    mine = member.post("/api/mcp-tokens", json={"name": "M", "scope": "careful"}).json()
    ok, out = _call(mcp_http, mine["token"], "run_scan", app_id=app_id, checks=["headers"])
    assert ok and out["status"] == "waiting_for_approval"
    r = admin.post(f"/api/mcp-approvals/{out['approval_id']}/approve")
    assert r.status_code == 200 and r.json()["status"] == "done", r.text
    member_id = member.get("/api/auth/me").json()["id"]
    scan = db.scalar(select(Scan).where(Scan.app_id == app_id))
    assert scan is not None and scan.started_by == member_id
