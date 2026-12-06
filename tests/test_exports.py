"""Tests for the dashboard downloads: the Issues list and the Logs as CSV or JSON with the page's
filters (and formulas defused), and one report as JSON, CSV or Markdown, each an attachment with
its file name.

Uses: the API client, app.services.findings, app.services.scans. Used by: pytest.
"""

import csv
import io
import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _finding(check: str, severity: Severity, title: str) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=Category.security,
        severity=severity,
        title=title,
        location="https://shop.example/",
        fix="Do the thing.",
    )


def _setup(db: Session) -> tuple[TestClient, int]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example", "name": "Shop"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    record_results(
        db,
        app,
        "headers",
        [
            _finding("headers.csp", Severity.critical, "=HYPERLINK(evil)"),
            _finding("headers.hsts", Severity.medium, "No HSTS"),
        ],
    )
    db.commit()
    return c, app_id


def test_issues_export_follows_the_filters(db: Session) -> None:
    c, app_id = _setup(db)
    r = c.get("/api/issues/export", params={"format": "csv", "severity": "medium"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith('attachment; filename="secflash-issues-')
    assert r.headers["cache-control"] == "no-store"
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert [row["title"] for row in rows] == ["No HSTS"]
    assert rows[0]["app_name"] == "Shop" and rows[0]["severity"] == "medium"

    r = c.get("/api/issues/export", params={"format": "csv"})
    titles = [row["title"] for row in csv.DictReader(io.StringIO(r.text))]
    assert titles == ["'=HYPERLINK(evil)", "No HSTS"]  # worst first; the formula is defused

    r = c.get("/api/issues/export", params={"format": "json", "q": "hsts"})
    assert r.headers["content-type"] == "application/json"
    body = json.loads(r.text)
    assert [i["title"] for i in body] == ["No HSTS"] and body[0]["app_id"] == app_id
    assert c.get("/api/issues/export", params={"format": "xml"}).status_code == 422


def test_logs_export_follows_the_filters(db: Session) -> None:
    c, _ = _setup(db)
    r = c.get("/api/events/export", params={"kind": "new_issue"})
    assert r.status_code == 200 and "secflash-logs-" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert {row["kind"] for row in rows} == {"new_issue"} and len(rows) == 2
    assert all(row["app_name"] == "Shop" for row in rows)
    body = json.loads(c.get("/api/events/export", params={"format": "json"}).text)
    assert {"app_added", "new_issue"} <= {e["kind"] for e in body}


def test_report_export_formats_and_not_found(db: Session) -> None:
    c, app_id = _setup(db)
    scan = Scan(app_id=app_id, kind="headers", status="done")
    db.add(scan)
    db.commit()
    for fmt, media, ext in (
        ("json", "application/json", "json"),
        ("csv", "text/csv", "csv"),
        ("markdown", "text/markdown", "md"),
    ):
        r = c.get(f"/api/reports/{scan.id}/export", params={"format": fmt})
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith(media)
        name = f'filename="secflash-shop.example-scan-{scan.id}.{ext}"'
        assert r.headers["content-disposition"] == f"attachment; {name}"
    assert "No HSTS" in c.get(f"/api/reports/{scan.id}/export", params={"format": "csv"}).text
    queued = Scan(app_id=app_id, kind="headers", status="queued")
    db.add(queued)
    db.commit()
    assert c.get(f"/api/reports/{queued.id}/export").status_code == 404
    assert c.get("/api/reports/9999/export").status_code == 404
