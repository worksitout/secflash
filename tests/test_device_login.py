"""Tests for signing in with the browser (the secflash command and the VS Code add-on): start,
pending, slow_down, allow, the one poll that gets the token and then nothing, deny, expiry, a
code never answered twice, the per-address limit on starting, who may allow (logged in with
two-factor, CSRF header), the token being exactly "Editor and installs" with no danger zone and
no expiry, that it works over MCP for check_file only, and that no code or token reaches the
log or the Activity events.

Uses: fastapi.testclient, the API client, the shared mcp_http fixture. Used by: pytest.
"""

import logging
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import DeviceLogin, Event, McpToken
from app.security import ratelimit
from app.services import device_login
from tests.helpers import PASSWORD, client, invite_user, setup_admin

RPC = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def _start(c: TestClient, kind: str = "cli", name: str | None = "laptop") -> dict[str, Any]:
    r = c.post("/api/device/start", json={"client": kind, "name": name})
    assert r.status_code == 200, r.text
    return dict(r.json())


def _poll(c: TestClient, device_code: str) -> Any:
    return c.post("/api/device/poll", json={"device_code": device_code})


def _rewind(db: Session, seconds: int = 30) -> None:
    """Pretend the last poll was a while ago, so the next is on time."""
    db.execute(update(DeviceLogin).values(last_polled_at=utcnow() - timedelta(seconds=seconds)))
    db.commit()


def _tools(mcp_http: TestClient, token: str) -> Any:
    return mcp_http.post(
        "/api/mcp",
        headers={**RPC, "Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )


def test_whole_flow_gives_one_checks_token_once(
    db: Session, mcp_http: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool, "vscode", "Filip's\x00 laptop")
    assert started["expires_in"] == 600 and started["interval"] == 5
    code = started["user_code"]
    assert len(code) == 9 and code[4] == "-"
    assert all(c in device_login.ALPHABET for c in code.replace("-", ""))
    assert started["verify_url"].endswith(f"/device?code={code}")
    assert len(started["device_code"]) >= 40

    # Only hashes are stored.
    row = db.scalar(select(DeviceLogin))
    assert row is not None
    assert started["device_code"] not in (row.device_hash, row.user_code_hash)
    assert code.replace("-", "") not in (row.device_hash, row.user_code_hash)

    first = _poll(tool, started["device_code"])
    assert first.status_code == 400 and first.json()["error"] == "authorization_pending"
    fast = _poll(tool, started["device_code"])
    assert fast.json()["error"] == "slow_down" and fast.json()["interval"] == 10

    # The page shows what asks, from where, and what the token may do; codes are typed loosely.
    shown = admin.get(f"/api/device/{code.lower().replace('-', '')}")
    assert shown.status_code == 200, shown.text
    body = shown.json()
    assert body["client"] == "vscode" and body["client_label"] == "VS Code"
    assert body["name"] == "Filip's laptop" and body["ip"] == "testclient"
    assert body["access"] == "Editor and installs"

    assert admin.post(f"/api/device/{code}/approve").json() == {"status": "approved"}
    # Answered: the code can't be shown or answered again.
    assert admin.get(f"/api/device/{code}").status_code == 404
    assert admin.post(f"/api/device/{code}/approve").status_code == 404
    assert admin.post(f"/api/device/{code}/deny").status_code == 404

    _rewind(db)
    got = _poll(tool, started["device_code"])
    assert got.status_code == 200, got.text
    token = got.json()["token"]
    assert token.startswith("sfm_") and got.json()["server_url"].startswith("http")

    # Spent: the same device code gets nothing more.
    _rewind(db)
    again = _poll(tool, started["device_code"])
    assert again.status_code == 400 and again.json()["error"] == "expired_token"

    rows = list(db.scalars(select(McpToken)))
    assert len(rows) == 1
    made = rows[0]
    assert made.name == "VS Code on Filip's laptop"
    assert made.scope == "checks" and made.modes is None
    assert made.danger == [] and made.expires_at is None
    listed = admin.get("/api/mcp-tokens").json()[0]
    assert listed["tools"] == ["check_file", "check_package", "check_packages"]
    assert listed["danger"] == []

    # It works over MCP, for the checks only.
    tools = _tools(mcp_http, token)
    assert tools.status_code == 200, tools.text
    names = {t["name"] for t in tools.json()["result"]["tools"]}
    assert "check_file" in names and "get_apps" not in names

    # Nothing secret in the server's log or in Activity (the test's own HTTP client logs the
    # addresses it calls, with the user code in the dashboard's; that log isn't the server's).
    secrets_ = [token, started["device_code"], code, code.replace("-", "")]
    logged = " ".join(r.getMessage() for r in caplog.records if not r.name.startswith("httpx"))
    events = " ".join(f"{e.message} {e.data}" for e in db.scalars(select(Event)))
    for s in secrets_:
        assert s not in logged and s not in events
    kinds = [e.kind for e in db.scalars(select(Event).order_by(Event.id))]
    assert "device_login_allowed" in kinds and "mcp_token_added" in kinds


def test_deny_answers_access_denied(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool)
    assert admin.post(f"/api/device/{started['user_code']}/deny").json() == {"status": "denied"}
    r = _poll(tool, started["device_code"])
    assert r.status_code == 400 and r.json()["error"] == "access_denied"
    assert admin.post(f"/api/device/{started['user_code']}/approve").status_code == 404
    assert db.scalar(select(McpToken)) is None


def test_expired_sign_in(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool)
    db.execute(update(DeviceLogin).values(expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()
    assert admin.get(f"/api/device/{started['user_code']}").status_code == 404
    assert admin.post(f"/api/device/{started['user_code']}/approve").status_code == 404
    assert _poll(tool, started["device_code"]).json()["error"] == "expired_token"
    assert _poll(tool, "not-a-real-device-code").json()["error"] == "expired_token"


def test_approved_but_expired_gives_no_token(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool)
    admin.post(f"/api/device/{started['user_code']}/approve")
    db.execute(update(DeviceLogin).values(expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()
    assert _poll(tool, started["device_code"]).json()["error"] == "expired_token"
    assert db.scalar(select(McpToken)) is None


def test_first_poll_after_allow_gets_the_token(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool, "cli", None)
    admin.post(f"/api/device/{started['user_code']}/approve")
    _poll(tool, started["device_code"])  # on time: the first poll gets the token
    made = db.scalar(select(McpToken))
    assert made is not None and made.name == "secflash CLI"


def test_starting_is_limited_per_address(db: Session) -> None:
    tool = client()
    for _ in range(ratelimit.MAX_DEVICE_STARTS):
        _start(tool)
    r = tool.post("/api/device/start", json={"client": "cli"})
    assert r.status_code == 429
    # It never counts against a login from the same address.
    assert not ratelimit.is_locked(db, "admin@example.com", "testclient")


def test_only_a_logged_in_person_with_two_factor_answers(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    tool = client()
    started = _start(tool)
    code = started["user_code"]

    # No session.
    assert tool.get(f"/api/device/{code}").status_code == 401
    assert tool.post(f"/api/device/{code}/approve").status_code == 401

    # Password only, two-factor not done yet.
    half = client()
    r = half.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert half.get(f"/api/device/{code}").status_code == 401
    assert half.post(f"/api/device/{code}/approve").status_code == 401

    # No CSRF header.
    no_csrf = admin.post(f"/api/device/{code}/approve", headers={"X-SecFlash": ""})
    assert no_csrf.status_code == 403

    # A member may, like on the MCP page; the token is theirs.
    member, _ = invite_user(admin)
    assert member.post(f"/api/device/{code}/approve").status_code == 200
    _rewind(db)
    assert _poll(tool, started["device_code"]).status_code == 200
    made = db.scalar(select(McpToken))
    me = member.get("/api/auth/me").json()
    assert made is not None and made.created_by == me["id"] and made.scope == "checks"


def test_wrong_client_kind_is_refused(db: Session) -> None:
    assert client().post("/api/device/start", json={"client": "browser"}).status_code == 422


def test_no_mcp_tool_signs_in(db: Session, mcp_http: TestClient) -> None:
    """Even a full-access token sees no tool for this: it is the dashboard's and the tools' own."""
    admin = client()
    setup_admin(admin)
    made = admin.post("/api/mcp-tokens", json={"name": "all", "scope": "full"}).json()
    names = {t["name"] for t in _tools(mcp_http, made["token"]).json()["result"]["tools"]}
    assert names and not any("device" in n or "sign" in n for n in names)
