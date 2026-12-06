"""Tests for the NIST SP 800-53 and CWE labels in the API and the report "by control": an issue
carries its code's controls (the issue, the list, the Issues download and MCP's issue brief), the
report's control table counts open findings and those fixed in the 30 days before the report,
names the checks that ran and the CWE classes, downloads as CSV, and the evidence pack PDF's data
carries the table and never the full report.
Uses: the API client, app.services (findings, report_pdf), app.mcptools.common,
tests.report_scenarios. Used by: pytest.
"""

import csv
import io

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.mcptools.common import finding_brief
from app.models import App, Finding, ReportPdf
from app.services import report_pdf
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.report_scenarios import build


def _issue_setup(db: Session) -> tuple[TestClient, int]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example", "name": "Shop"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    found = [
        FindingIn(
            check_id="headers.hsts_missing",
            category=Category.security,
            severity=Severity.medium,
            title="No HSTS",
            location="https://shop.example/",
        ),
        FindingIn(
            check_id="speed.lh.unused-javascript",
            category=Category.speed,
            severity=Severity.medium,
            title="Unused JavaScript",
            location="https://shop.example/",
        ),
    ]
    record_results(db, app, "headers", found[:1])
    record_results(db, app, "speed", found[1:])
    db.commit()
    return c, app_id


def test_issues_carry_their_codes_nist_controls(db: Session) -> None:
    c, _ = _issue_setup(db)
    items = {i["title"]: i for i in c.get("/api/issues").json()["items"]}
    hsts = items["No HSTS"]
    assert hsts["code"] == "SF-SEC-101"
    assert hsts["cwe"] == [319] and hsts["nist"] == ["SC-8", "SC-8(1)"]
    assert items["Unused JavaScript"]["nist"] == []
    one = c.get(f"/api/issues/{hsts['id']}").json()
    assert one["nist"] == ["SC-8", "SC-8(1)"]
    r = c.get("/api/issues/export", params={"format": "csv"})
    rows = {row["title"]: row for row in csv.DictReader(io.StringIO(r.text))}
    assert rows["No HSTS"]["nist"] == "SC-8 SC-8(1)" and rows["Unused JavaScript"]["nist"] == ""
    f = db.scalars(select(Finding).where(Finding.id == hsts["id"])).one()
    assert finding_brief(f)["nist"] == ["SC-8", "SC-8(1)"]


def test_report_by_control_counts_checks_and_classes(db: Session) -> None:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    db.commit()
    r = c.get(f"/api/reports/{scan.id}/controls")
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["title"] == "NIST SP 800-53 Rev. 5" and view["window_days"] == 30
    assert view["report_id"].startswith("SF-R-")
    rows = {x["id"]: x for x in view["controls"]}
    # The CSP finding and the nosniff note are open; both are about mobile code (SC-18).
    sc18 = rows["SC-18"]
    assert sc18["name"] == "Mobile Code" and sc18["open"] == 2
    assert "Security headers" in [ch["label"] for ch in sc18["checks"]]
    assert {f["code"] for f in sc18["findings"]} == {"SF-SEC-104", "SF-SEC-106"}
    assert {"id": 693, "name": "Protection Mechanism Failure"} in sc18["cwe"]
    # The server version shown in the earlier scan was fixed in this one: Configuration Settings.
    cm6 = rows["CM-6"]
    assert cm6["open"] == 0 and cm6["fixed"] == 1
    fixed = cm6["findings"][0]
    assert fixed["code"] == "SF-SEC-108" and fixed["status"] == "fixed" and fixed["fixed_at"]
    # A control is listed only when a check that ran looks at it; ids come in NIST's order.
    ran = {x["kind"] for x in view["runs"]}
    assert "code_scan" not in ran and "CM-10" not in rows
    ids = [x["id"] for x in view["controls"]]
    assert ids.index("AC-22") < ids.index("CM-6") < ids.index("SC-8") < ids.index("SC-18")
    assert all(run["started_at"] for run in view["runs"])


def test_report_by_control_csv(db: Session) -> None:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    db.commit()
    r = c.get(f"/api/reports/{scan.id}/controls", params={"format": "csv"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "-controls.csv" in r.headers["content-disposition"]
    rows = {row["control"]: row for row in csv.DictReader(io.StringIO(r.text))}
    assert rows["SC-18"]["name"] == "Mobile Code"
    assert rows["SC-18"]["open_findings"] == "2" and rows["CM-6"]["fixed_in_30_days"] == "1"
    assert rows["SC-18"]["open_codes"] == "SF-SEC-104 SF-SEC-106"
    assert "CWE-693" in rows["SC-18"]["weakness_classes"].split()
    assert "Security headers" in rows["SC-18"]["checks_that_ran"]
    assert c.get("/api/reports/99999/controls").status_code == 404


def test_evidence_pack_pdf_carries_the_table_only(db: Session) -> None:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    db.commit()
    r = c.post(f"/api/reports/{scan.id}/pdf", json={"variant": "controls"})
    assert r.status_code == 202, r.text
    pdf = db.get(ReportPdf, r.json()["id"], populate_existing=True)
    assert pdf is not None
    pdf.status = "running"
    token = report_pdf.mint_token(db, pdf)
    db.commit()
    worker = client()
    worker.headers["X-Render-Token"] = token
    body = worker.post("/api/render/report").json()
    assert body["variant"] == "controls"
    assert "report" not in body and "customer" not in body
    assert {x["id"] for x in body["controls"]["controls"]} >= {"SC-18", "CM-6"}
    assert body["controls"]["runs"]
