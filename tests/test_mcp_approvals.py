"""Tests for Ask first over MCP: a call to an Ask first tool doesn't run but waits as a request
(the assistant gets a clear waiting answer, the owner an in-app alert, Activity an entry; the same
call repeated finds the same request), approving it in the dashboard runs it as the token and the
assistant collects the result by repeating the call or with get_approvals (another token's
requests stay hidden), denying it says so, requests expire, the hourly limits, Block, revoked
tokens and the attack-check rule still hold for an approved call, apps added stay pending, a
token can't pile up requests, bad arguments are refused before anything waits, and the OAuth
consent page can set Ask first too.

Uses: fastapi.testclient, the shared mcp_http fixture, app.services.mcp_approvals.
Used by: pytest.
"""

from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Event, McpApproval, Scan
from app.services import mcp_approvals
from app.services.mcp_tokens import SCANS_PER_HOUR
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _rpc
from tests.test_mcp_oauth import REDIRECT, _pkce, _register, _start


def _setup(scope: str = "careful") -> tuple[TestClient, dict[str, Any], int]:
    c = client()
    setup_admin(c)
    t = c.post("/api/mcp-tokens", json={"name": "Claude Code", "scope": scope}).json()
    app_id = c.post("/api/apps", json={"url": "https://ask.example"}).json()["id"]
    return c, t, app_id


def _waiting(mcp_http: TestClient, token: str, tool: str, **args: Any) -> dict[str, Any]:
    ok, out = _call(mcp_http, token, tool, **args)
    assert ok, out
    assert out["status"] == "waiting_for_approval", out
    assert "Waiting for the owner to approve this in SecFlash" in out["message"]
    return dict(out)


def test_ask_first_waits_then_runs_once_approved(db: Session, mcp_http: TestClient) -> None:
    c, t, app_id = _setup()
    token = t["token"]
    out = _waiting(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    approval_id = out["approval_id"]
    assert f"get_approvals with approval_id {approval_id}" in out["message"]
    assert db.scalar(select(Scan).where(Scan.app_id == app_id)) is None  # nothing ran yet
    # The same call again finds the same request; nothing new waits.
    again = _waiting(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    assert again["approval_id"] == approval_id
    # The owner is told: an in-app alert (also sent to the channels) and an Activity entry.
    alert = db.scalar(select(Alert).where(Alert.kind == "mcp_approval"))
    assert alert is not None and "Claude Code asks to run run_scan" in alert.title
    assert alert.link == "/settings/mcp?tab=approvals" and "MCP →" not in alert.message
    assert db.scalar(select(Event).where(Event.kind == "mcp_approval_asked")) is not None

    listed = c.get("/api/mcp-approvals").json()
    assert [p["id"] for p in listed["pending"]] == [approval_id]
    p = listed["pending"][0]
    assert p["tool"] == "run_scan" and p["arguments"] == {"app_id": app_id, "checks": ["headers"]}
    assert p["token_name"] == "Claude Code" and "max 5 an hour" in p["note"]
    ok, mine = _call(mcp_http, token, "get_approvals", approval_id=approval_id)
    assert ok and mine["status"] == "pending"

    r = c.post(f"/api/mcp-approvals/{approval_id}/approve")
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "done" and '"scan_id"' in r.json()["result_preview"]
    scan = db.scalar(select(Scan).where(Scan.app_id == app_id))
    assert scan is not None and scan.trigger == "mcp"  # it ran as the token, over MCP
    started = db.scalar(select(Event).where(Event.kind == "scan_started"))
    assert started is not None and started.actor == "mcp"
    assert started.data["token_id"] == t["id"]
    db.refresh(alert)
    assert alert.seen_at is not None  # answered, so the alert is seen
    assert c.post(f"/api/mcp-approvals/{approval_id}/approve").status_code == 409  # only once

    # The assistant collects the result by repeating the call, once; then it asks afresh.
    ok, result = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    assert ok and result["scan_id"] == scan.id
    fresh = _waiting(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    assert fresh["approval_id"] != approval_id
    assert len(db.scalars(select(Scan).where(Scan.app_id == app_id)).all()) == 1


def test_get_approvals_shows_the_outcome_and_only_its_own(
    db: Session, mcp_http: TestClient
) -> None:
    c, t, app_id = _setup()
    out = _waiting(mcp_http, t["token"], "update_app_settings", app_id=app_id, schedule="daily")
    assert c.post(f"/api/mcp-approvals/{out['approval_id']}/approve").status_code == 200
    ok, one = _call(mcp_http, t["token"], "get_approvals", approval_id=out["approval_id"])
    assert ok and one["status"] == "done" and one["outcome"]["schedule"] == "daily"
    ok, listed = _call(mcp_http, t["token"], "get_approvals")
    assert ok and [a["approval_id"] for a in listed["approvals"]] == [out["approval_id"]]
    # Collected through get_approvals, so the same call asks again.
    again = _waiting(mcp_http, t["token"], "update_app_settings", app_id=app_id, schedule="daily")
    assert again["approval_id"] != out["approval_id"]
    other = c.post("/api/mcp-tokens", json={"name": "Other", "scope": "careful"}).json()
    ok, msg = _call(mcp_http, other["token"], "get_approvals", approval_id=out["approval_id"])
    assert not ok and "No approval request" in msg
    ok, theirs = _call(mcp_http, other["token"], "get_approvals")
    assert ok and theirs["approvals"] == []


def test_denied_requests_say_so(db: Session, mcp_http: TestClient) -> None:
    c, t, _ = _setup()
    out = _waiting(mcp_http, t["token"], "add_app", url="https://denied.example")
    r = c.post(f"/api/mcp-approvals/{out['approval_id']}/deny")
    assert r.status_code == 200 and r.json()["status"] == "denied"
    assert c.post(f"/api/mcp-approvals/{out['approval_id']}/approve").status_code == 409
    ok, msg = _call(mcp_http, t["token"], "add_app", url="https://denied.example")
    assert not ok and "denied" in msg
    assert db.scalar(select(App).where(App.url == "https://denied.example")) is None
    events = c.get("/api/events", params={"kind": "mcp_approval_denied"}).json()
    assert events and "add_app" in events[0]["message"]


def test_requests_expire(db: Session, mcp_http: TestClient) -> None:
    c, t, app_id = _setup()
    out = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    row = db.get(McpApproval, out["approval_id"])
    assert row is not None
    assert row.expires_at - row.created_at == mcp_approvals.APPROVAL_TTL
    row.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    listed = c.get("/api/mcp-approvals").json()
    assert listed["pending"] == [] and listed["recent"][0]["status"] == "expired"
    r = c.post(f"/api/mcp-approvals/{out['approval_id']}/approve")
    assert r.status_code == 409 and "expired" in r.text
    assert c.post(f"/api/mcp-approvals/{out['approval_id']}/deny").status_code == 409
    fresh = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    assert fresh["approval_id"] != out["approval_id"]
    assert c.post("/api/mcp-approvals/999999/approve").status_code == 404


def test_an_approved_call_keeps_the_hourly_limit(db: Session, mcp_http: TestClient) -> None:
    c, t, app_id = _setup()
    out = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    for _ in range(SCANS_PER_HOUR):
        db.add(
            Event(
                kind="scan_started",
                message="earlier",
                actor="mcp",
                data={"token_id": t["id"]},
            )
        )
    db.commit()
    r = c.post(f"/api/mcp-approvals/{out['approval_id']}/approve")
    assert r.status_code == 200
    assert r.json()["status"] == "failed" and "in the last hour" in r.json()["error"]
    assert db.scalar(select(Scan).where(Scan.app_id == app_id)) is None
    ok, msg = _call(mcp_http, t["token"], "run_scan", app_id=app_id)
    assert not ok and "failed" in msg and "in the last hour" in msg


def test_block_revoke_and_attack_checks_still_hold(db: Session, mcp_http: TestClient) -> None:
    c, t, app_id = _setup()
    # Set to Block after asking: approving doesn't run it.
    out = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    modes = {**t["modes"], "run_scan": "block"}
    c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "modes": modes})
    r = c.post(f"/api/mcp-approvals/{out['approval_id']}/approve").json()
    assert r["status"] == "failed" and "Block" in r["error"]
    ok, msg = _call(mcp_http, t["token"], "run_scan", app_id=app_id)
    assert not ok and "isn't allowed to use run_scan" in msg  # Block refuses outright now
    # An attack-style check asked for and approved is still refused by the tool.
    c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "careful"})
    atk = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id, checks=["zap_full"])
    r = c.post(f"/api/mcp-approvals/{atk['approval_id']}/approve").json()
    assert r["status"] == "failed" and "Unknown checks" in r["error"]
    assert db.scalar(select(Scan).where(Scan.app_id == app_id)) is None
    # An app added on approval still waits as pending (rule 17).
    add = _waiting(mcp_http, t["token"], "add_app", url="https://approved.example")
    assert c.post(f"/api/mcp-approvals/{add['approval_id']}/approve").json()["status"] == "done"
    added = db.scalar(select(App).where(App.url == "https://approved.example"))
    assert added is not None and added.status == "pending" and added.added_via == "mcp"
    # A revoked token's request doesn't run.
    late = _waiting(mcp_http, t["token"], "update_alerts", mark_all_seen=True)
    assert c.delete(f"/api/mcp-tokens/{t['id']}").status_code == 204
    r = c.post(f"/api/mcp-approvals/{late['approval_id']}/approve").json()
    assert r["status"] == "failed" and "revoked" in r["error"]


def test_bad_arguments_and_too_many_requests(
    db: Session, mcp_http: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, t, app_id = _setup()
    ok, msg = _call(mcp_http, t["token"], "run_scan", app_id="not a number")
    assert not ok and "app_id" in msg
    assert c.get("/api/mcp-approvals").json()["pending"] == []
    monkeypatch.setattr(mcp_approvals, "MAX_PENDING", 2)
    _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    _waiting(mcp_http, t["token"], "run_scan", app_id=app_id, checks=["tls"])
    ok, msg = _call(mcp_http, t["token"], "run_scan", app_id=app_id, checks=["headers"])
    assert not ok and "2 requests waiting" in msg


def test_alerts_off_still_waits_and_admins_only(db: Session, mcp_http: TestClient) -> None:
    c, t, app_id = _setup()
    set_setting(db, "alerts_enabled", "app_down")
    db.commit()
    out = _waiting(mcp_http, t["token"], "run_scan", app_id=app_id)
    assert db.scalar(select(Alert).where(Alert.kind == "mcp_approval")) is None
    assert c.get("/api/mcp-approvals").json()["pending"][0]["id"] == out["approval_id"]
    stranger = client()
    assert stranger.get("/api/mcp-approvals").status_code == 401
    assert stranger.post(f"/api/mcp-approvals/{out['approval_id']}/approve").status_code == 401


def test_read_tools_can_ask_first_too(db: Session, mcp_http: TestClient) -> None:
    c, t, _ = _setup("read")
    modes = {**t["modes"], "get_activity": "ask"}
    r = c.patch(f"/api/mcp-tokens/{t['id']}", json={"scope": "custom", "modes": modes})
    assert r.status_code == 200
    out = _waiting(mcp_http, t["token"], "get_activity", limit=5)
    assert c.post(f"/api/mcp-approvals/{out['approval_id']}/approve").json()["status"] == "done"
    ok, result = _call(mcp_http, t["token"], "get_activity", limit=5)
    assert ok and "events" in result


def test_consent_page_can_set_ask_first(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    client_id = _register(mcp_http)
    verifier, challenge = _pkce()
    req_id = _start(mcp_http, client_id, challenge)
    back = admin.post(
        f"/api/mcp-oauth/requests/{req_id}/approve",
        json={"scope": "custom", "modes": {"get_apps": "allow", "add_app": "ask"}},
    )
    assert back.status_code == 200, back.text
    code = parse_qs(urlsplit(back.json()["redirect"]).query)["code"][0]
    tok = mcp_http.post(
        "/api/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    ).json()
    assert tok["scope"] == "read full"
    listed = _rpc(mcp_http, tok["access_token"], "tools/list", {}).json()["result"]["tools"]
    assert {x["name"] for x in listed} == {"get_apps", "add_app"}
    _waiting(mcp_http, tok["access_token"], "add_app", url="https://oauth-ask.example")
    row = admin.get("/api/mcp-tokens").json()[0]
    assert row["scope"] == "custom" and row["modes"]["add_app"] == "ask"
    # The careful preset is a consent choice too.
    req2 = _start(mcp_http, _register(mcp_http), challenge)
    ok = admin.post(f"/api/mcp-oauth/requests/{req2}/approve", json={"scope": "careful"})
    assert ok.status_code == 200
