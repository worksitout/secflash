"""Tests for "Mark as expected" on issues: one action, no reason, the issue leaves the open lists,
scores, counts and alerts, stays that way on later scans, never "comes back", shows under its own
status, and Undo brings it back. Members can do it, each change is logged with the person, and over
MCP a critical issue is refused, as for Ignore.

Uses: app.models, app.services (findings, report_rows, summary), the API client,
worker.jobs.github_issues. Used by: pytest.
"""

import csv
import io
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Event, Finding, FindingEvent, GithubIssue
from app.services.findings import record_results
from app.services.report_rows import make_rows, row_out
from app.services.summary import app_summary
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _findings, _token
from worker.jobs.github_issues import _action


def _found(check_id: str, severity: Severity = Severity.medium, loc: str = "/") -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=severity,
        title=check_id,
        location=f"https://shop.example{loc}",
    )


def _setup(db: Session) -> tuple[TestClient, App]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    return c, app


def _one(db: Session, app: App, check_id: str) -> Finding:
    found = db.scalar(select(Finding).where(Finding.app_id == app.id, Finding.check_id == check_id))
    assert found is not None
    return found


def _mark(c: TestClient, finding_id: int) -> dict[str, Any]:
    r = c.patch(f"/api/issues/{finding_id}", json={"status": "expected"})
    assert r.status_code == 200, r.text
    out: dict[str, Any] = r.json()
    return out


def _open_count(c: TestClient, app_id: int) -> int:
    total: int = c.get("/api/issues", params={"app_id": app_id}).json()["total"]
    return total


def test_marking_needs_no_reason_and_leaves_the_open_list(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp"), _found("headers.hsts")])
    db.commit()
    f = _one(db, app, "headers.csp")
    assert _open_count(c, app.id) == 2

    assert _mark(c, f.id)["status"] == "expected"
    assert _open_count(c, app.id) == 1

    shown = c.get("/api/issues", params={"app_id": app.id, "status": "expected"}).json()
    assert [i["id"] for i in shown["items"]] == [f.id]
    assert c.get("/api/issues", params={"status": "ignored"}).json()["total"] == 0

    # The timeline says so, and the person is in Activity, like Ignore.
    kinds = [e["kind"] for e in c.get(f"/api/issues/{f.id}").json()["timeline"]]
    assert kinds == ["first_seen", "marked_expected"]
    ev = db.scalar(select(Event).where(Event.kind == "issue_marked_expected"))
    assert ev is not None and ev.actor == "user" and ev.user_id is not None
    assert ev.message == "headers.csp"


def test_expected_issue_stops_counting_toward_the_score(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp", Severity.critical)])
    db.commit()
    assert app_summary(db, app, with_uptime=False)["scores"]["security"] == 75
    _mark(c, _one(db, app, "headers.csp").id)
    db.expire_all()
    assert app_summary(db, app, with_uptime=False)["scores"]["security"] == 100


def test_undo_brings_it_back_and_logs_it(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    f = _one(db, app, "headers.csp")
    _mark(c, f.id)

    r = c.patch(f"/api/issues/{f.id}", json={"status": "open"})
    assert r.status_code == 200 and r.json()["status"] == "open"
    assert _open_count(c, app.id) == 1
    kinds = [e["kind"] for e in c.get(f"/api/issues/{f.id}").json()["timeline"]]
    assert kinds == ["first_seen", "marked_expected", "reopened"]
    assert db.scalar(select(Event).where(Event.kind == "issue_reopened")) is not None


def test_expected_stays_on_later_scans_without_alerts_or_coming_back(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    f = _one(db, app, "headers.csp")
    _mark(c, f.id)
    db.expire_all()

    # Seen again at a worse severity: still expected, nothing new, no alert.
    out = record_results(db, app, "headers", [_found("headers.csp", Severity.critical)])
    db.commit()
    assert not (out.new or out.came_back or out.still_open or out.worsened or out.fixed)
    assert f.status == "expected"
    assert db.scalar(select(Alert)) is None

    # Gone from a run: not "fixed". Seen again: not "came back".
    out = record_results(db, app, "headers", [])
    db.commit()
    assert f.status == "expected" and not out.fixed
    out = record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    assert f.status == "expected" and not out.came_back
    kinds = list(db.scalars(select(FindingEvent.kind).where(FindingEvent.finding_id == f.id)))
    assert kinds == ["first_seen", "marked_expected"]


def test_bulk_marks_and_undoes_many(db: Session) -> None:
    c, app = _setup(db)
    record_results(
        db,
        app,
        "headers",
        [_found("headers.csp", Severity.critical), _found("headers.hsts"), _found("headers.xfo")],
    )
    db.commit()
    a, b, gone = (_one(db, app, k) for k in ("headers.csp", "headers.hsts", "headers.xfo"))
    c.patch(f"/api/issues/{gone.id}", json={"status": "fixed"})

    r = c.post("/api/issues/bulk", json={"action": "expect", "ids": [a.id, b.id, gone.id, 999999]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["changed"] == 2
    why = {s["id"]: s["reason"] for s in out["skipped"]}
    assert "open" in why[gone.id] and why[999999] == "no such issue"
    ev = db.scalar(select(Event).where(Event.kind == "issue_marked_expected"))
    assert ev is not None and ev.message == "2 issues marked expected"

    r = c.post("/api/issues/bulk", json={"action": "expect", "ids": [a.id]})
    assert r.json()["skipped"][0]["reason"] == "already expected"

    r = c.post("/api/issues/bulk", json={"action": "reopen", "ids": [a.id, b.id]})
    assert r.json()["changed"] == 2
    assert _open_count(c, app.id) == 2


def test_only_open_issues_and_never_uptime(db: Session) -> None:
    c, app = _setup(db)
    down = FindingIn(
        check_id="uptime.down",
        category=Category.uptime,
        severity=Severity.critical,
        title="Down",
        location="https://shop.example/",
    )
    record_results(db, app, "uptime", [down])
    record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    # An outage closes by itself; marked expected it would silence the next down alert.
    r = c.patch(f"/api/issues/{_one(db, app, 'uptime.down').id}", json={"status": "expected"})
    assert r.status_code == 422 and "uptime" in r.json()["detail"].lower()

    f = _one(db, app, "headers.csp")
    c.patch(f"/api/issues/{f.id}", json={"status": "fixed"})
    r = c.patch(f"/api/issues/{f.id}", json={"status": "expected"})
    assert r.status_code == 422 and "open" in r.json()["detail"]


def test_members_can_mark_as_expected(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    member, _ = invite_user(c, "m@example.com")
    f = _one(db, app, "headers.csp")
    assert member.patch(f"/api/issues/{f.id}", json={"status": "expected"}).status_code == 200


def test_exports_leave_expected_out_of_the_open_list(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp"), _found("headers.hsts")])
    db.commit()
    _mark(c, _one(db, app, "headers.csp").id)
    text = c.get("/api/issues/export", params={"app_id": app.id}).text
    assert [r["title"] for r in csv.DictReader(io.StringIO(text))] == ["headers.hsts"]
    text = c.get("/api/issues/export", params={"app_id": app.id, "status": "expected"}).text
    assert [r["title"] for r in csv.DictReader(io.StringIO(text))] == ["headers.csp"]


def test_report_row_lists_the_repeat_it_merged(db: Session) -> None:
    """Marking a report row must take its ZAP repeat along, or the row comes back as that repeat."""
    _, app = _setup(db)
    own = _found("headers.nosniff_missing")
    repeat = FindingIn(
        check_id="zap.10021",
        category=Category.security,
        severity=Severity.info,
        title="X-Content-Type-Options missing",
        location="https://shop.example/#zap-10021",
    )
    record_results(db, app, "headers", [own])
    record_results(db, app, "zap", [repeat])
    db.commit()
    rows = make_rows(list(db.scalars(select(Finding).where(Finding.app_id == app.id))))
    assert len(rows) == 1
    out = row_out(rows[0], None, None)
    assert out["finding_ids"] == [_one(db, app, "headers.nosniff_missing").id]
    assert out["also_ids"] == [_one(db, app, "zap.10021").id]


def test_github_issue_closes_and_reopens_with_it() -> None:
    open_map = GithubIssue(state="open", closed_reason="")
    assert _action(Finding(status="expected", manual_fixed=False), open_map) == "close_ignored"
    closed = GithubIssue(state="closed", closed_reason="ignored")
    assert _action(Finding(status="open", manual_fixed=False), closed) == "reopen"


def test_over_mcp_critical_is_refused_and_get_issues_shows_it(
    db: Session, mcp_http: TestClient
) -> None:
    c, token, _ = _token("full")
    app_id = c.post("/api/apps", json={"url": "https://exp.example"}).json()["id"]
    _findings(db, app_id, [Severity.critical, Severity.medium])
    ok, page = _call(mcp_http, token, "get_issues", app_id=app_id)
    crit, med = page["issues"]

    ok, msg = _call(mcp_http, token, "update_issues", issue_ids=[crit["id"]], status="expected")
    assert not ok and "owner" in msg

    # No reason needed; one left out of a batch says why.
    ok, out = _call(
        mcp_http, token, "update_issues", issue_ids=[med["id"], crit["id"]], status="expected"
    )
    assert ok and [f["id"] for f in out["updated"]] == [med["id"]]
    assert out["updated"][0]["status"] == "expected"
    assert out["refused"][0]["issue_id"] == crit["id"]

    ok, listed = _call(mcp_http, token, "get_issues", app_id=app_id, status="expected")
    assert ok and [i["id"] for i in listed["issues"]] == [med["id"]]
    ok, listed = _call(mcp_http, token, "get_issues", app_id=app_id)
    assert ok and [i["id"] for i in listed["issues"]] == [crit["id"]]
    ok, one = _call(mcp_http, token, "get_issues", issue_id=med["id"])
    assert ok and one["status"] == "expected"
    assert one["timeline"][-1]["kind"] == "marked_expected"
    kinds = [e["kind"] for e in c.get("/api/events", params={"actor": "mcp"}).json()]
    assert "issue_marked_expected" in kinds

    ok, out = _call(mcp_http, token, "update_issues", issue_ids=[med["id"]], status="open")
    assert ok and out["updated"][0]["status"] == "open"
