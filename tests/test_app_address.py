"""Tests for changing an app's address (POST /api/apps/:id/address, MCP update_app_settings(url)):
the SSRF guard runs again, pages, URL settings and issues move with it, the custom header goes to
the new origin only (or is removed), Gatus watches the new address, refusals, and MCP puts the app
back to pending.

Uses: tests.helpers, tests.mcp_helpers (MCP call helpers), app.services.findings,
worker.jobs.uptime. Used by: pytest.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Event, Finding, FindingEvent, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from core.request_header import ScopedHeader
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.uptime import build_config


def _issue(check: str, location: str) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=Category.security,
        severity=Severity.medium,
        title=check,
        location=location,
    )


def _app(c: TestClient, url: str = "https://old.example") -> dict[str, Any]:
    r = c.post("/api/apps", json={"url": url})
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_moving_an_app_moves_pages_settings_and_issues(db: Session) -> None:
    c = client()
    setup_admin(c)
    a = _app(c)
    r = c.patch(
        f"/api/apps/{a['id']}",
        json={
            "key_pages": ["https://old.example/", "https://old.example/pricing"],
            "graphql_url": "/graphql",
            "openapi_path": "https://docs.other.example/openapi.json",
            "test_login_url": "https://old.example/login",
            "custom_header_name": "x-vercel-protection-bypass",
            "custom_header_value": "s3cret-value",
        },
    )
    assert r.status_code == 200, r.text
    app = db.get(App, a["id"])
    assert app is not None
    record_results(
        db,
        app,
        "headers",
        [
            _issue("headers.hsts_missing", "https://old.example/"),
            _issue("email.spf", "old.example"),
            _issue("headers.csp_missing", "https://elsewhere.example/"),
        ],
    )
    db.commit()

    r = c.post(f"/api/apps/{a['id']}/address", json={"url": "https://new.example:8443"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["app"]["url"] == "https://new.example:8443"
    assert out["app"]["host"] == "new.example"
    assert 8443 in out["app"]["allowed_ports"]
    assert [p["url"] for p in out["app"]["pages"]] == [
        "https://new.example:8443/",
        "https://new.example:8443/pricing",
    ]
    assert out["app"]["graphql_url"] == "https://new.example:8443/graphql"
    assert out["app"]["openapi_path"] == "https://docs.other.example/openapi.json"  # elsewhere
    assert out["app"]["test_login_url"] == "https://new.example:8443/login"
    assert out["custom_header"] == "sent to https://new.example:8443"
    assert out["app"]["custom_header_set"] is True
    assert out["issues_moved"] == 2 and out["issues_kept"] == 0

    db.expire_all()
    locs = {f.check_id: f.location for f in db.scalars(select(Finding))}
    assert locs == {
        "headers.hsts_missing": "https://new.example:8443/",
        "email.spf": "new.example",
        "headers.csp_missing": "https://elsewhere.example/",
    }
    moved = db.scalars(select(FindingEvent).where(FindingEvent.kind == "address_changed"))
    assert len(list(moved)) == 2
    # The next report at the new address sees the same issue: it stays open, not new.
    app = db.get(App, a["id"])
    assert app is not None
    outcome = record_results(
        db, app, "headers", [_issue("headers.hsts_missing", "https://new.example:8443/")]
    )
    assert not outcome.new and len(outcome.still_open) == 1

    ev = db.scalars(select(Event).where(Event.kind == "settings_changed")).all()[-1]
    assert "old.example" in ev.message and "new.example" in ev.message
    assert "s3cret" not in ev.message and "s3cret" not in str(ev.data)
    assert ev.data["old_url"] == "https://old.example"

    # The header goes to the new exact origin only.
    h = ScopedHeader("x-vercel-protection-bypass", "v", app.url)
    assert h.for_url("https://new.example:8443/a") and not h.for_url("https://old.example/")

    # Gatus watches the new address under the same endpoint.
    cfg = build_config([app], check_dns=False)
    ep = next(e for e in cfg["endpoints"] if e["name"] == f"app-{app.id}")
    assert ep["url"] == "https://new.example:8443/"


def test_remove_header_and_collisions(db: Session) -> None:
    c = client()
    setup_admin(c)
    a = _app(c)
    c.patch(
        f"/api/apps/{a['id']}",
        json={"custom_header_name": "x-bypass", "custom_header_value": "abc"},
    )
    app = db.get(App, a["id"])
    assert app is not None
    record_results(
        db,
        app,
        "headers",
        [
            _issue("headers.hsts_missing", "https://old.example/"),
            # Already seen at the new address (it redirected there): stays where it is.
            _issue("headers.hsts_missing", "https://new.example/"),
        ],
    )
    db.commit()
    r = c.post(
        f"/api/apps/{a['id']}/address",
        json={"url": "https://new.example", "remove_custom_header": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["custom_header"] == "removed"
    assert r.json()["app"]["custom_header_set"] is False
    assert r.json()["app"]["custom_header_name"] is None
    assert r.json()["issues_moved"] == 0 and r.json()["issues_kept"] == 1


def test_refusals(db: Session) -> None:
    c = client()
    setup_admin(c)
    a = _app(c)
    _app(c, "https://taken.example")
    base = f"/api/apps/{a['id']}/address"
    assert c.post(base, json={"url": "https://old.example/"}).status_code == 422  # unchanged
    assert c.post(base, json={"url": "https://taken.example"}).status_code == 409
    for blocked in ("http://localhost", "http://10.0.0.5", "ftp://new.example", "http://api"):
        r = c.post(base, json={"url": blocked})
        assert r.status_code == 422, (blocked, r.text)
    db.add(Scan(app_id=a["id"], kind="full", status="running"))
    db.commit()
    r = c.post(base, json={"url": "https://new.example"})
    assert r.status_code == 409 and "running" in r.json()["detail"]
    member, _ = invite_user(c)
    assert member.post(base, json={"url": "https://new.example"}).status_code == 403
    assert c.get(f"/api/apps/{a['id']}").json()["url"] == "https://old.example"


def test_mcp_address_change_goes_back_to_pending(db: Session, mcp_http: TestClient) -> None:
    c, read_token, _ = _token("read")
    a = _app(c, "https://mcp-old.example")
    ok, err = _call(mcp_http, read_token, "update_app_settings", app_id=a["id"], url="https://x.ex")
    assert not ok and "read-only" in err
    full = c.post("/api/mcp-tokens", json={"name": "Full", "scope": "full"}).json()["token"]
    ok, msg = _call(mcp_http, full, "update_app_settings", app_id=a["id"], url="http://127.0.0.1")
    assert not ok and "Can't move the app" in msg
    ok, out = _call(
        mcp_http, full, "update_app_settings", app_id=a["id"], url="https://mcp-new.example"
    )
    assert ok, out
    assert out["status"] == "pending" and out["address"]["new_url"] == "https://mcp-new.example"
    got = c.get(f"/api/apps/{a['id']}").json()
    assert got["status"] == "pending" and got["url"] == "https://mcp-new.example"
    # Nothing scans it until an admin approves the new address.
    ok, msg = _call(mcp_http, full, "run_scan", app_id=a["id"])
    assert not ok
    assert c.post(f"/api/apps/{a['id']}/approve").status_code == 200
