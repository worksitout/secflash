"""Tests for when ZAP findings close: never by another check of the same scan, and a baseline run
closes only passive findings while a full run closes both. ZAP runs against the fake test site
through a fake zap-control (the fake_zap fixture) that writes the reports the plan asks for.

Uses: worker.jobs.zap, worker.main.run_one, app.services.findings, tests.site.server,
tests.conftest (fake_zap).
Used by: pytest.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App, Finding, Job, Scan
from app.services.findings import record_results
from app.services.projects import default_project
from app.services.scans import recheck_kind
from core.checks import zap_needs_active
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs import zap
from worker.main import run_one

PASSIVE = {"10038": "CSP Header Not Set", "10020": "Missing Anti-clickjacking Header"}
ACTIVE = {"40018": "SQL Injection"}


def _status(db: Session) -> dict[str, str]:
    db.expire_all()
    return {f.check_id: f.status for f in db.query(Finding).filter_by(source="zap")}


def _run_scan(db: Session, c: Any, app_id: int, kinds: list[str]) -> None:
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": kinds})
    assert r.status_code == 201, r.text
    while run_one(db):
        pass


def test_zap_runs_close_findings_only_when_they_can_see_them(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    fake_zap["base"] = bad_app.url
    csp = {"10038": PASSIVE["10038"]}

    # One scan runs both. The baseline sees two passive issues; the full run minutes later sees
    # only one of them (it got a firewall challenge page) plus an SQL injection.
    fake_zap["runs"] = [(PASSIVE, {}), (csp, ACTIVE)]
    _run_scan(db, c, app_id, ["zap_baseline", "zap_full"])
    assert {j.status for j in db.query(Job)} == {"done"}
    # Seen by the baseline in this scan: the full run not seeing it doesn't close it.
    assert _status(db) == {"zap.10038": "open", "zap.10020": "open", "zap.40018": "open"}
    by_id = {f.check_id: f for f in db.query(Finding)}
    assert by_id["zap.10038"].evidence["scan_type"] == "passive"  # in the pre-active report
    assert by_id["zap.10038"].evidence["mode"] == "full"
    assert by_id["zap.40018"].evidence["scan_type"] == "active"
    assert by_id["zap.10020"].evidence["scan_type"] == "passive"
    # Re-checking a passive issue last seen by the full run needs no attack.
    assert recheck_kind(by_id["zap.10038"]) == "zap_baseline"
    assert recheck_kind(by_id["zap.40018"]) == "zap_full"

    # A later baseline sees only the CSP issue: the passive clickjacking one is fixed, the
    # SQL injection (active, invisible to a baseline) stays open.
    fake_zap["runs"] = [(csp, {})]
    _run_scan(db, c, app_id, ["zap_baseline"])
    assert _status(db) == {"zap.10038": "open", "zap.10020": "fixed", "zap.40018": "open"}

    # A later full run that no longer finds the SQL injection closes it.
    fake_zap["runs"] = [(csp, {})]
    _run_scan(db, c, app_id, ["zap_full"])
    assert _status(db) == {"zap.10038": "open", "zap.10020": "fixed", "zap.40018": "fixed"}


def _item(check_id: str, **evidence: str) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=Severity.medium,
        title=check_id,
        location=f"https://x.example/#{check_id}",
        evidence=evidence,
    )


def test_a_check_never_closes_what_another_check_of_the_same_scan_saw(db: Session) -> None:
    project = default_project(db).id
    app = App(project_id=project, name="x", url="https://x.example", host="x.example")
    db.add(app)
    db.flush()
    first = Scan(app_id=app.id, kind="custom", trigger="manual", status="running", summary={})
    db.add(first)
    db.flush()
    record_results(db, app, "zap", [_item("a"), _item("b")], scan=first)
    out = record_results(db, app, "zap", [_item("a")], scan=first)
    assert out.fixed == []  # same scan: "b" was just seen
    second = Scan(app_id=app.id, kind="custom", trigger="manual", status="running", summary={})
    db.add(second)
    db.flush()
    out = record_results(db, app, "zap", [_item("a")], scan=second)
    assert [f.check_id for f in out.fixed] == ["b"]  # a later scan may close it


def test_tag_scan_type_and_needs_active() -> None:
    base = [_item("zap.10038", plugin_id="10038"), _item("zap.40018", plugin_id="40018")]
    zap.tag_scan_type(base, "baseline", None)
    assert [f.evidence["scan_type"] for f in base] == ["passive", "passive"]
    full = [_item("zap.10038", plugin_id="10038"), _item("zap.40018", plugin_id="40018")]
    zap.tag_scan_type(full, "full", {"10038"})
    assert [f.evidence["scan_type"] for f in full] == ["passive", "active"]
    unknown = [_item("zap.40018", plugin_id="40018")]
    zap.tag_scan_type(unknown, "full", None)  # no pre-active report: left to the mode
    assert "scan_type" not in unknown[0].evidence

    assert zap_needs_active({"scan_type": "active", "mode": "full"})
    assert not zap_needs_active({"scan_type": "passive", "mode": "full"})
    assert zap_needs_active({"mode": "full"})  # older findings: the mode that saw them
    assert not zap_needs_active({"mode": "baseline"})
    assert not zap_needs_active(None)


def test_full_plan_writes_a_report_before_the_active_scan() -> None:
    plan = zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode="full",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/report-1.json",
        passive_report_path="/zap/wrk/report-1-passive.json",
    )
    jobs = [(j["type"], j.get("parameters", {}).get("reportFile")) for j in plan["jobs"]]
    assert jobs.index(("report", "report-1-passive")) < jobs.index(("activeScan", None))
    assert jobs[-1] == ("report", "report-1")
    base = zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode="baseline",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/report-1.json",
        passive_report_path="/zap/wrk/report-1-passive.json",
    )
    assert [j["type"] for j in base["jobs"]].count("report") == 1  # nothing active to tell apart
