"""Tests for reports a commit started that ran only the code scan: the list marks them and can
leave them out or list only them, the report says what it is and links the newest report that
had the other groups, and get_scans says the same over MCP.

Uses: tests.report_scenarios, the API client, the MCP test helpers. Used by: pytest.
"""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Scan
from core.checks import is_commit_code_scan
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call
from tests.report_scenario_data import F, M, email_findings, headers_findings
from tests.report_scenarios import make_app, run_scan

CODE = {"code_scan": [F("code.secret.x", M, "A key in the repo")]}


def _commit_scan(db: Session, app: App) -> Scan:
    return run_scan(db, app, CODE, trigger="commit", summary={"kinds": ["code_scan"]})


def _setup(db: Session) -> tuple[TestClient, App, Scan, Scan]:
    c = client()
    setup_admin(c)
    app = make_app(db)
    app.repo = "acme/shop"
    full = run_scan(
        db,
        app,
        {"headers": headers_findings(), "email_dns": email_findings()},
        kind="full",
        ago=timedelta(hours=3),
    )
    return c, app, full, _commit_scan(db, app)


def test_only_a_commits_code_scan_counts() -> None:
    assert is_commit_code_scan("commit", ["code_scan"])
    assert not is_commit_code_scan("manual", ["code_scan"])  # a person picked it
    assert not is_commit_code_scan("commit", ["code_scan", "headers"])
    assert not is_commit_code_scan("commit", None)


def test_the_list_marks_them_and_filters_them(db: Session) -> None:
    c, _, full, commit = _setup(db)
    rows = {r["id"]: r for r in c.get("/api/scans").json()}
    assert rows[commit.id]["commit_code_scan"] is True
    assert rows[full.id]["commit_code_scan"] is False
    without = [r["id"] for r in c.get("/api/scans", params={"commit_code": "false"}).json()]
    only = [r["id"] for r in c.get("/api/scans", params={"commit_code": "true"}).json()]
    assert without == [full.id] and only == [commit.id]


def test_the_report_says_what_it_is_and_links_the_other_groups(db: Session) -> None:
    c, _, full, commit = _setup(db)
    head = c.get(f"/api/reports/{commit.id}").json()["report"]
    assert head["kind_label"] == "Code scan after a commit"
    assert head["commit_code_scan"] is True
    assert head["other_groups"]["id"] == full.id and head["other_groups"]["finished_at"]
    # A report with the groups says nothing of the kind.
    other = c.get(f"/api/reports/{full.id}").json()["report"]
    assert other["commit_code_scan"] is False and other["other_groups"] is None


def test_no_link_when_no_report_had_the_other_groups(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = make_app(db)
    app.repo = "acme/shop"
    _commit_scan(db, app)
    second = _commit_scan(db, app)
    head = c.get(f"/api/reports/{second.id}").json()["report"]
    assert head["commit_code_scan"] is True and head["other_groups"] is None


def test_get_scans_says_it_too(db: Session, mcp_http: TestClient) -> None:
    c, _, full, commit = _setup(db)
    token = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    ok, out = _call(mcp_http, token, "get_scans")
    assert ok
    rows = {r["scan_id"]: r for r in out["scans"]}
    assert rows[commit.id]["commit_code_scan"] is True
    assert rows[commit.id]["label"] == "Code scan after a commit"
    assert "other groups weren't part of this run" in rows[commit.id]["note"]
    assert "commit_code_scan" not in rows[full.id]
