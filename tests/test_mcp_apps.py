"""Tests for the MCP app and server tools over HTTP (app.mcptools.apps, app_settings, servers):
get_app by sections (with trends and the SBOM counts), get_servers and update_app_settings
(schedule and scope).
Uses: fastapi.testclient (with the app's lifespan), tests.mcp_helpers. Used by: pytest.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Finding, Scan, SpeedRun
from core.findings import Severity
from tests.mcp_helpers import _call, _findings, _token


def test_get_app_trends_section(
    db: Session, mcp_http: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.trends.uptime_days",
        lambda key, days: {"available": True, "known": True, "days": [], "percent": 99.9},
    )
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://trend.example"}).json()["id"]
    when = utcnow() - timedelta(days=3)
    db.add(
        Scan(
            app_id=app_id,
            kind="full",
            status="done",
            finished_at=when,
            summary={
                "report_scores": {"groups": {"security": 40}, "overall": 40},
                "open_counts": {"critical": 2, "medium": 1, "info": 0},
            },
        )
    )
    db.commit()
    ok, base = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and "trends" not in base
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id, sections=["trends"])
    assert ok and "scores" not in out
    t = out["trends"]
    assert t["period_days"] == 30 and t["reports"] == 1
    assert t["scores"]["security"] == {"latest": 40, "change": None}
    assert t["open_issues"]["at_start"]["critical"] == 2
    assert t["median_days_to_fix"] is None and t["uptime_percent"] == 99.9
    assert "series" not in t and "days" not in t


def test_get_app_sections(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://sect.example"}).json()["id"]
    _findings(db, app_id, [Severity.critical])
    ok, base = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and base["open_issues"]["critical"] == 1 and "uptime" in base and "scores" in base
    assert "speed" not in base and "scope" not in base and "re_plan" not in base

    db.add(SpeedRun(app_id=app_id, page_url="https://sect.example/", score=91, lcp_ms=1200.0))
    db.commit()
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id, sections=["speed", "scope"])
    assert ok and "scores" not in out
    assert out["speed"]["pages"][0]["latest"]["score"] == 91
    assert out["scope"]["key_pages"] == ["https://sect.example/"]
    assert "node_modules" in out["scope"]["repo"]["exclude"]

    ok, out = _call(mcp_http, token, "get_app", app_id=app_id, sections=["re_plan"])
    assert ok and out["re_plan"]["checked"] is False and "run_scan" in out["re_plan"]["note"]
    db.add(CheckResult(app_id=app_id, source="re_probe", data={}))
    db.add(
        Finding(
            app_id=app_id,
            fingerprint="f" * 64,
            source="re_probe",
            check_id="re.graphql_introspection",
            category="re",
            severity="medium",
            title="GraphQL introspection is on",
            location="https://sect.example/graphql",
            evidence={"fix_prompt": "Turn introspection off."},
            fix="introspection: false",
        )
    )
    db.commit()
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id, sections=["re_plan"])
    assert ok and out["re_plan"]["score"] == 85
    assert out["re_plan"]["plan"][0]["fix_prompt"] == "Turn introspection off."
    ok, msg = _call(mcp_http, token, "get_app", app_id=999999)
    assert not ok and "get_apps" in msg
    ok, msg = _call(mcp_http, token, "get_app", app_id=app_id, sections=["secrets"])
    assert not ok


def test_get_app_sbom_counts(db: Session, mcp_http: TestClient) -> None:
    from app.services import sbom

    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://sbom.example"}).json()["id"]
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and "sbom" not in out  # no repo, no SBOM
    app = db.get(App, app_id)
    assert app is not None
    app.repo = "me/shop"
    db.commit()
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and "next code scan" in out["sbom"]["note"]
    sbom.store(db, app_id, "me/shop", "abc123", {"bomFormat": "CycloneDX"}, (42, 7))
    db.commit()
    ok, out = _call(mcp_http, token, "get_app", app_id=app_id)
    assert ok and out["sbom"]["packages"] == 42 and out["sbom"]["licenses"] == 7
    assert (
        out["sbom"]["download"] == f"/api/apps/{app_id}/sbom" and out["sbom"]["commit"] == "abc123"
    )


def test_servers_over_mcp(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    ok, out = _call(mcp_http, token, "get_servers")
    assert ok and out["servers"][0]["is_local"] is True
    # The timings are readable over MCP; nothing there changes them.
    assert {"check": "Machine health", "every": "every 5 minutes"} in out["timings"]
    ok, posture = _call(mcp_http, token, "get_servers", server_id=out["servers"][0]["id"])
    assert ok and posture["audit"] is None and "hasn't been audited" in posture["note"]
    ok, msg = _call(mcp_http, token, "get_servers", server_id=999999)
    assert not ok and "get_servers" in msg


def test_app_settings_over_mcp(db: Session, mcp_http: TestClient) -> None:
    c, read_token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://scope-mcp.example"}).json()["id"]
    ok, err = _call(
        mcp_http, read_token, "update_app_settings", app_id=app_id, website_exclude=["/x"]
    )
    assert not ok and "read-only" in err
    full = c.post("/api/mcp-tokens", json={"name": "Full", "scope": "full"}).json()["token"]
    ok, out = _call(
        mcp_http,
        full,
        "update_app_settings",
        app_id=app_id,
        website_exclude=["/admin", " ", "# note"],
        repo_include=["apps/web"],
    )
    assert ok, out
    assert out["scope"]["website"]["exclude"] == ["/admin"]
    assert out["scope"]["repo"]["include"] == ["apps/web"]
    assert "node_modules" in out["scope"]["repo"]["exclude"]  # untouched lists stay
    assert c.get(f"/api/apps/{app_id}").json()["scope_exclude"] == "/admin"
    ok, out = _call(mcp_http, full, "update_app_settings", app_id=app_id, schedule="daily")
    assert ok and out["schedule"] == "daily" and out["schedule_hours"] == 24
    assert out["scope"]["website"]["exclude"] == ["/admin"]  # a schedule change keeps the scope

    box = c.post("/api/servers", json={"name": "Box", "host": "box.example.com"}).json()
    ok, msg = _call(
        mcp_http, full, "update_app_settings", server_id=box["id"], website_exclude=["/x"]
    )
    assert not ok and "only has a schedule" in msg
    ok, msg = _call(mcp_http, full, "update_app_settings", app_id=app_id)
    assert not ok and "Give schedule" in msg
    kinds = [e["kind"] for e in c.get("/api/events", params={"actor": "mcp"}).json()]
    assert "scope_changed" in kinds and "schedule_changed" in kinds
