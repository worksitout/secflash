"""Tests for the MCP issue tools over HTTP (app.mcptools.issues): get_issues (list, one, the OWASP
filter) and update_issues on several at once.
Uses: fastapi.testclient (with the app's lifespan), tests.mcp_helpers. Used by: pytest.
"""

import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Finding
from app.services.findings import record_results
from core.codes import CODES
from core.codes.guide import guide
from core.findings import Category, FindingIn, Severity
from tests.mcp_helpers import _call, _findings, _rpc, _token, _token_more


def test_issues_list_and_one(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://many.example"}).json()["id"]
    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id)
    assert ok and page == {"issues": [], "total": 0, "next_offset": None}
    ok, msg = _call(mcp_http, token, "get_issues", issue_id=999)
    assert not ok and "No issue with id 999" in msg

    _findings(db, app_id, [Severity.info] * 4 + [Severity.medium, Severity.critical])
    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id, limit=2)
    assert ok and page["total"] == 6 and page["next_offset"] == 2
    assert [f["severity"] for f in page["issues"]] == ["critical", "medium"]
    ok, last = _call(mcp_http, token, "get_issues", app_id=app_id, limit=4, offset=2)
    assert ok and len(last["issues"]) == 4 and last["next_offset"] is None
    ok, crit = _call(mcp_http, token, "get_issues", app_id=app_id, severity="critical")
    assert ok and crit["total"] == 1
    ok, one = _call(mcp_http, token, "get_issues", issue_id=page["issues"][0]["id"])
    assert ok and "untrusted_site_content" in one["evidence"] and one["fix"] == "Do the thing."
    assert one["timeline"]


def test_one_issue_carries_our_fix_text_and_a_list_does_not(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://guide.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    items = [
        FindingIn(
            check_id=check_id,
            category=Category.security,
            severity=Severity.medium,
            title=check_id,
            location=f"https://guide.example/#{check_id}",
            fix="The check's own words.",
        )
        for check_id in ("headers.no_https", "zap.10021", "nuclei.something")
    ]
    record_results(db, app, "headers", items)
    db.commit()
    by_check = {f.check_id: f.id for f in db.query(Finding).filter_by(app_id=app_id)}

    ok, one = _call(mcp_http, token, "get_issues", issue_id=by_check["headers.no_https"])
    assert ok and one["fix"] == "The check's own words."
    assert one["guide"]["code"] == one["code"] == "SF-SEC-201"
    assert one["guide"]["why"].startswith("Over plain http")
    assert "redirect" in " ".join(one["guide"]["steps"])
    assert one["guide"]["example"]["for"] == "Caddy"
    assert one["guide"]["refs"]

    # A code that repeats another reads that code's text; a catch-all has none, and says so.
    ok, repeat = _call(mcp_http, token, "get_issues", issue_id=by_check["zap.10021"])
    assert ok and repeat["guide"]["steps"]
    ok, plain = _call(mcp_http, token, "get_issues", issue_id=by_check["nuclei.something"])
    assert ok and plain["guide"] is None and plain["fix"] == "The check's own words."

    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id)
    assert ok and all("guide" not in i and "fix" not in i for i in page["issues"])


def test_every_guide_stays_small() -> None:
    sizes = {}
    for code in CODES:
        ids = [m for m in code.match if not m.endswith(".")] or [m + "x" for m in code.match]
        for check_id in ids[:1]:
            text = guide(check_id, "security")
            if text is not None:
                sizes[code.code] = len(json.dumps(text))
    assert len(sizes) > 100
    assert max(sizes.values()) < 3000, max(sizes, key=lambda k: sizes[k])


def test_issues_carry_and_filter_by_owasp(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://owasp.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    record_results(
        db,
        app,
        "zap",
        [
            FindingIn(
                check_id=cid,
                category=Category.security,
                severity=Severity.medium,
                title=title,
                location="https://owasp.example/",
            )
            for cid, title in (("zap.40018", "SQL injection"), ("zap.20019", "Open redirect"))
        ],
    )
    db.commit()
    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id)
    by = {i["title"]: i for i in page["issues"]}
    assert ok and by["SQL injection"]["code"] == "SF-SEC-601"
    assert by["SQL injection"]["owasp"] == ["A05"] and by["SQL injection"]["cwe"] == [89]
    assert by["Open redirect"]["owasp"] == ["A01"]
    ok, a05 = _call(mcp_http, token, "get_issues", app_id=app_id, owasp="a05")
    assert ok and a05["total"] == 1 and a05["issues"][0]["title"] == "SQL injection"
    ok, none = _call(mcp_http, token, "get_issues", app_id=app_id, owasp="A09")
    assert ok and none["total"] == 0
    ok, msg = _call(mcp_http, token, "get_issues", owasp="A42")
    assert not ok and "Unknown OWASP category A42" in msg
    tools = {
        t["name"]: t for t in _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    }
    assert "OWASP Top 10:2025" in tools["get_issues"]["description"]
    assert "owasp" in tools["get_issues"]["inputSchema"]["properties"]


def test_update_issues_ignores_and_reopens_several(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    _, read_token, _ = _token_more(c, "read")
    app_id = c.post("/api/apps", json={"url": "https://ign.example"}).json()["id"]
    _findings(db, app_id, [Severity.critical, Severity.medium, Severity.info])
    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id)
    crit, med, info = page["issues"]
    ok, msg = _call(
        mcp_http, read_token, "update_issues", issue_ids=[med["id"]], status="ignored", reason="x"
    )
    assert not ok and "read-only" in msg
    ok, msg = _call(
        mcp_http, token, "update_issues", issue_ids=[crit["id"]], status="ignored", reason="fp"
    )
    assert not ok and "only be ignored by the owner" in msg  # as before: never over MCP
    ok, msg = _call(mcp_http, token, "update_issues", issue_ids=[med["id"]], status="ignored")
    assert not ok and "reason" in msg

    ok, out = _call(
        mcp_http,
        token,
        "update_issues",
        issue_ids=[med["id"], info["id"], crit["id"], 999999],
        status="ignored",
        reason="staging only",
    )
    assert ok and {f["id"] for f in out["updated"]} == {med["id"], info["id"]}
    assert all(f["status"] == "ignored" for f in out["updated"])
    refused = {r["issue_id"]: r["reason"] for r in out["refused"]}
    assert "owner" in refused[crit["id"]] and "No issue" in refused[999999]
    db.expire_all()
    assert db.get(Finding, crit["id"]).status == "open"  # type: ignore[union-attr]

    ok, out = _call(mcp_http, token, "update_issues", issue_ids=[med["id"]], status="open")
    assert ok and out["updated"][0]["status"] == "open"
    ok, msg = _call(mcp_http, token, "update_issues", issue_ids=[med["id"]], status="open")
    assert not ok and "Only ignored, expected or snoozed issues can be reopened" in msg
    kinds = [e["kind"] for e in c.get("/api/events", params={"actor": "mcp"}).json()]
    assert kinds.count("issue_ignored") == 2 and "issue_reopened" in kinds
