"""Tests for the MCP scan tools over HTTP (app.mcptools.scans): get_scans (list, one, report,
export, an ended scan's new issues), and secflash-cli talking to the real server.
Uses: fastapi.testclient (with the app's lifespan), tests.mcp_helpers, secflash_cli.
Used by: pytest.
"""

import io
import json
from typing import cast

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from secflash_cli.main import run as cli_run
from tests.mcp_helpers import _call, _findings, _token, _token_more


def test_scans_reports_and_export(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://exp.example"}).json()["id"]
    ok, msg = _call(mcp_http, token, "get_scans", app_id=app_id, report=True)
    assert not ok and "no finished scan" in msg
    ok, msg = _call(mcp_http, token, "get_scans", app_id=app_id, format="markdown")
    assert not ok and "no finished scan" in msg
    ok, msg = _call(mcp_http, token, "get_scans", report=True)
    assert not ok and "scan_id" in msg

    db.add(Scan(app_id=app_id, kind="full", trigger="manual", status="running", progress="2/5"))
    db.commit()
    _findings(db, app_id, [Severity.critical, Severity.info])
    ok, listed = _call(mcp_http, token, "get_scans", app_id=app_id)
    assert ok and [s["status"] for s in listed["scans"]] == ["done", "running"]
    assert "checks" in listed["scans"][0]  # a finished scan (a report) says what it checked
    ok, running = _call(mcp_http, token, "get_scans", status="running")
    assert ok and running["scans"][0]["progress"] == "2/5"
    done_id, running_id = listed["scans"][0]["scan_id"], listed["scans"][1]["scan_id"]
    ok, one = _call(mcp_http, token, "get_scans", scan_id=running_id)
    assert ok and one["status"] == "running" and one["jobs"] == []
    assert one["summary"] == "Report in progress: 0 of 0 checks done." and one["next_steps"] == []
    ok, one = _call(mcp_http, token, "get_scans", scan_id=done_id)
    # The built-in summary and the issues to fix first.
    assert ok and one["summary_source"] == "built-in" and "luna" not in one
    assert isinstance(one["summary"], str) and isinstance(one["next_steps"], list)
    ok, msg = _call(mcp_http, token, "get_scans", scan_id=running_id, report=True)
    assert not ok and "has no report yet" in msg
    ok, msg = _call(mcp_http, token, "get_scans", scan_id=999999)
    assert not ok and "999999" in msg

    ok, rep = _call(mcp_http, token, "get_scans", app_id=app_id, report=True)
    assert ok and rep["scan"]["id"] == done_id and len(rep["open"]) == 2
    assert rep["summary"]["source"] == "built-in"
    ok, md = _call(mcp_http, token, "get_scans", scan_id=done_id, format="markdown")
    assert ok and md["content"].startswith("# SecFlash report") and md["filename"].endswith(".md")
    assert "## Summary" in md["content"] and "## Next steps" in md["content"]
    assert md["print_url"].endswith(f"/reports/{done_id}")
    ok, csv_out = _call(mcp_http, token, "get_scans", app_id=app_id, format="csv")
    lines = csv_out["content"].splitlines()
    assert ok and lines[0].startswith("id,code,owasp,cwe,nist,severity") and len(lines) == 3
    assert lines[0].endswith(",fix_order")  # each issue's place in the built-in next steps
    assert ",'=Issue" in csv_out["content"]  # formula-looking cells are defused
    ok, js = _call(mcp_http, token, "get_scans", app_id=app_id, format="json")
    assert ok and len(json.loads(js["content"])["open"]) == 2
    ok, msg = _call(mcp_http, token, "get_scans", scan_id=999999, format="json")
    assert not ok and "999999" in msg


def test_ended_scan_lists_its_new_issues(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://new-issues.example"}).json()["id"]
    _findings(db, app_id, [Severity.info, Severity.critical])
    ok, listed = _call(mcp_http, token, "get_scans", app_id=app_id)
    first = listed["scans"][0]["scan_id"]
    ok, one = _call(mcp_http, token, "get_scans", scan_id=first)
    assert ok and one["new_issue_counts"] == {"critical": 1, "medium": 0, "info": 1}
    assert [i["severity"] for i in one["new_issues"]] == ["critical", "info"]  # worst first
    assert one["report_url"].endswith(f"/reports/{first}") and one["failed_checks"] == []

    _findings(db, app_id, [Severity.info, Severity.critical])  # the same two, seen again
    ok, listed = _call(mcp_http, token, "get_scans", app_id=app_id)
    second = listed["scans"][0]["scan_id"]
    ok, again = _call(mcp_http, token, "get_scans", scan_id=second)
    assert ok and second != first and again["new_issues"] == []
    assert again["new_issue_counts"] == {"critical": 0, "medium": 0, "info": 0}

    db.add(Scan(app_id=app_id, kind="full", trigger="manual", status="running"))
    db.commit()
    ok, listed = _call(mcp_http, token, "get_scans", app_id=app_id, status="running")
    ok, live = _call(mcp_http, token, "get_scans", scan_id=listed["scans"][0]["scan_id"])
    assert ok and "new_issues" not in live and "report_url" not in live  # only once it ended


def test_cli_talks_to_the_real_server(db: Session, mcp_http: TestClient) -> None:
    """secflash-cli over the real /api/mcp: Ask first answered in the dashboard, the scan, the new
    issue failing the build, the issues listing, and a read-only token refused with exit 4."""
    c, token, _ = _token("careful")  # run_scan is Ask first
    app_id = c.post("/api/apps", json={"url": "https://cli.example"}).json()["id"]
    _findings(db, app_id, [Severity.medium])  # an older issue, not new in the next scan

    def worker(_s: float) -> None:
        """Stands in for the owner (approves the waiting call) and then for the worker (the
        queued scan runs and finds one new critical issue)."""
        db.expire_all()
        pending = c.get("/api/mcp-approvals").json()["pending"]
        if pending:
            assert c.post(f"/api/mcp-approvals/{pending[0]['id']}/approve").status_code == 200
            return
        scan = db.query(Scan).filter_by(app_id=app_id, status="queued").one_or_none()
        if scan is None:
            return
        scan.status, scan.started_at = "running", utcnow()
        item = FindingIn(
            check_id="c9.critical",
            category=Category.security,
            severity=Severity.critical,
            title="New hole",
            location="https://cli.example/",
        )
        # Another source than the older issue's, so that one stays open.
        record_results(db, db.get(App, app_id), "tls", [item], scan=scan)  # type: ignore[arg-type]
        scan.status, scan.finished_at = "done", utcnow()
        db.commit()

    def cli(*argv: str, as_token: str = token) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        env = {"SECFLASH_TOKEN": as_token}
        http = cast(httpx.Client, mcp_http)  # the test client speaks httpx's Client API
        code = cli_run(list(argv), env, http=http, out=out, err=err, sleep=worker)
        assert as_token not in out.getvalue() + err.getvalue()
        return code, out.getvalue() + err.getvalue()

    base = ["--url", "http://testserver", "--app", "https://cli.example"]
    code, text = cli("scan", *base, "--checks", "headers", "--wait", "5m")
    assert code == 1, text
    assert "waiting for approval" in text and "Started scan" in text
    assert "New in this scan: 1 critical, 0 medium, 0 info" in text and "New hole" in text
    assert "Open now: 1 critical, 1 medium, 0 info" in text and "/reports/" in text
    code, text = cli("issues", *base)
    assert code == 0 and "2 open issue(s)" in text
    _, read_only, _ = _token_more(c, "read")
    code, text = cli("scan", *base, as_token=read_only)
    assert code == 4 and "read-only" in text
