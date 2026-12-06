"""Tests for the OWASP Top 10 labels on issues: the API's issues carry owasp and cwe from their
code, GET /api/issues?owasp=A05 keeps only that category (and refuses an unknown id), the Issues
download and the report exports (JSON, CSV, Markdown) carry the field, and the report counts open
issues per category.

Uses: the API client, app.services.findings. Used by: pytest.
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


def _f(check: str, category: Category, severity: Severity, title: str) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=category,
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
        "zap",
        [
            _f("zap.40018", Category.security, Severity.critical, "SQL injection"),  # A05
            _f("zap.40012", Category.security, Severity.critical, "Reflected XSS"),  # A05
            _f("zap.90022", Category.security, Severity.medium, "Stack trace"),  # A02 + A10
        ],
    )
    record_results(
        db,
        app,
        "headers",
        [_f("headers.hsts_missing", Category.security, Severity.medium, "No HSTS")],  # A04
    )
    record_results(
        db,
        app,
        "re_static",
        [_f("re.hidden_routes", Category.re, Severity.info, "Admin route named")],  # none
    )
    db.commit()
    return c, app_id


def test_issues_carry_owasp_and_filter_by_it(db: Session) -> None:
    c, _ = _setup(db)
    items = {i["title"]: i for i in c.get("/api/issues").json()["items"]}
    assert items["SQL injection"]["owasp"] == ["A05"] and items["SQL injection"]["cwe"] == [89]
    assert items["Stack trace"]["owasp"] == ["A02", "A10"]
    assert items["Admin route named"]["owasp"] == [] and items["Admin route named"]["cwe"] == []

    page = c.get("/api/issues", params={"owasp": "A05"}).json()
    assert sorted(i["title"] for i in page["items"]) == ["Reflected XSS", "SQL injection"]
    assert page["total"] == 2 and page["by_severity"] == {"critical": 2}
    lower = c.get("/api/issues", params={"owasp": "a10"}).json()  # case doesn't matter
    assert [i["title"] for i in lower["items"]] == ["Stack trace"]
    both = c.get("/api/issues", params=[("owasp", "A04"), ("owasp", "A10")]).json()
    assert {i["title"] for i in both["items"]} == {"No HSTS", "Stack trace"}
    assert c.get("/api/issues", params={"owasp": "A09"}).json()["total"] == 0
    r = c.get("/api/issues", params={"owasp": "A11"})
    assert r.status_code == 422 and "A11" in r.text


def test_issue_download_has_owasp_columns(db: Session) -> None:
    c, _ = _setup(db)
    r = c.get("/api/issues/export", params={"format": "csv", "owasp": "A10"})
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert [(row["title"], row["owasp"], row["cwe"]) for row in rows] == [
        ("Stack trace", "A02 A10", "209")
    ]
    body = json.loads(c.get("/api/issues/export", params={"format": "json"}).text)
    assert {tuple(i["owasp"]) for i in body} >= {("A05",), ("A04",), ()}


def test_report_counts_and_exports_owasp(db: Session) -> None:
    c, app_id = _setup(db)
    scan = Scan(app_id=app_id, kind="full", status="done")
    db.add(scan)
    db.commit()
    report = c.get(f"/api/reports/{scan.id}").json()
    assert report["owasp"]["title"] == "OWASP Top 10:2025"
    counts = {x["id"]: x["count"] for x in report["owasp"]["categories"]}
    assert counts == {"A02": 1, "A04": 1, "A05": 2, "A10": 1}  # Top 10 order, none at zero
    assert [x["id"] for x in report["owasp"]["categories"]] == ["A02", "A04", "A05", "A10"]

    def export(fmt: str) -> str:
        r = c.get(f"/api/reports/{scan.id}/export", params={"format": fmt})
        assert r.status_code == 200, r.text
        return r.text

    rows = {row["title"]: row for row in csv.DictReader(io.StringIO(export("csv")))}
    assert rows["SQL injection"]["code"] == "SF-SEC-601"
    assert rows["SQL injection"]["owasp"] == "A05" and rows["SQL injection"]["cwe"] == "89"
    assert rows["Admin route named"]["owasp"] == ""
    data = json.loads(export("json"))
    assert {f["title"]: f["owasp"] for f in data["open"]}["No HSTS"] == ["A04"]
    assert data["owasp"]["categories"][0]["id"] == "A02"
    md = export("markdown")
    assert "## OWASP Top 10:2025" in md and "- A05 Injection: 2 open" in md
    assert "not an audit" in md
    assert "SF-SEC-601 · OWASP A05" in md
