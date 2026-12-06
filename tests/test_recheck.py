"""Tests for re-checking one finding: ZAP findings re-run the mode that saw them, a baseline run
never marks the active scan's findings fixed, and MCP can't re-check its way into an attack-style
check while the dashboard still can.

Uses: app.services.findings, app.services.scans, the MCP helpers in tests.mcp_helpers.
Used by: pytest.
"""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Finding, Job
from app.services.findings import record_results
from app.services.scans import recheck_kind
from core.findings import Category, FindingIn, Severity
from tests.mcp_helpers import _call, _token


def _item(check_id: str, mode: str | None = None) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=Severity.medium,
        title=check_id,
        location=f"https://shop.example/#{check_id}",
        evidence={"mode": mode} if mode else {},
    )


def _app(c: TestClient, db: Session) -> App:
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    return app


def test_zap_recheck_runs_the_mode_that_found_it() -> None:
    def f(evidence: dict[str, str]) -> Finding:
        return Finding(source="zap", evidence=evidence)

    assert recheck_kind(f({"mode": "full"})) == "zap_full"
    assert recheck_kind(f({"mode": "baseline"})) == "zap_baseline"
    assert recheck_kind(f({})) == "zap_baseline"  # older findings: the look-only mode
    assert recheck_kind(Finding(source="js_checks", evidence={})) == "page_visit"


def test_baseline_run_keeps_active_scan_findings_open(db: Session, mcp_http: TestClient) -> None:
    c, _, _ = _token("read")
    app = _app(c, db)
    record_results(db, app, "zap", [_item("zap.40018", "full"), _item("zap.10038", "full")])
    # The baseline run sees the passive one again but can't see the SQL injection.
    out = record_results(
        db,
        app,
        "zap",
        [_item("zap.10038", "baseline")],
        keep_open=lambda f: (f.evidence or {}).get("mode") == "full",
    )
    assert out.fixed == []
    sqli = db.query(Finding).filter_by(check_id="zap.40018").one()
    assert sqli.status == "open"


def test_mcp_recheck_refuses_attack_checks(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    app = _app(c, db)
    record_results(db, app, "load_test", [_item("load.slow")])
    record_results(db, app, "zap", [_item("zap.40018", "full")])
    record_results(db, app, "headers", [_item("headers.csp")])
    db.commit()
    by_check = {f.check_id: f.id for f in db.query(Finding)}

    for check in ("load.slow", "zap.40018"):
        ok, msg = _call(mcp_http, token, "run_scan", issue_ids=[by_check[check]])
        assert not ok and "attack-style" in msg
    # Several at once: the look-only one starts, the attack-style ones say why they didn't.
    ok, started = _call(mcp_http, token, "run_scan", issue_ids=list(by_check.values()))
    assert ok and [r["issue_id"] for r in started["rechecks"]] == [by_check["headers.csp"]]
    assert started["rechecks"][0]["status"] == "queued"
    assert {r["issue_id"] for r in started["refused"]} == {
        by_check["load.slow"],
        by_check["zap.40018"],
    }
    assert all("attack-style" in r["reason"] for r in started["refused"])
    db.expire_all()
    assert {j.kind for j in db.query(Job)} == {"headers"}

    # The dashboard (a person, after the warning) can still re-check them.
    r = c.post(f"/api/issues/{by_check['zap.40018']}/recheck")
    assert r.status_code == 201, r.text
    db.expire_all()
    assert "zap_full" in {j.kind for j in db.query(Job)}
