"""Tests for comparing two reports (app.services.report_compare): issues as New, Fixed, Still open,
Came back and Ignored from each one's timeline, checks that ran in only one left out as not
compared, scores per group, speed for the pages both measured, the API's refusals (not finished,
other app, itself, missing), members allowed, the JSON and Markdown export, MCP get_scans
compare_to, and the large report fixture the dashboard tests use, replayed through two scans.

Uses: tests.helpers, tests.mcp_helpers (MCP call helpers), app.models, app.services.
Used by: pytest.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, Job, Project, Scan, SpeedRun
from app.services.findings import record_results
from app.services.issue_status import set_status
from app.services.report_compare import compare_reports
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token

LARGE = (
    Path(__file__).parent.parent
    / "web"
    / "src"
    / "components"
    / "report"
    / "fixtures"
    / "large.json"
)
URL = "https://shop.example"


def _app(db: Session, url: str = URL) -> App:
    project = db.query(Project).first()
    if project is None:
        project = Project(name="P")
        db.add(project)
        db.flush()
    host = url.split("//")[1]
    app = App(name=host, url=url, host=host, project_id=project.id)
    db.add(app)
    db.commit()
    return app


def _scan(
    db: Session,
    app: App,
    results: dict[str, list[FindingIn]],
    *,
    scores: dict[str, Any] | None = None,
    speed: Sequence[tuple[str, str, int]] = (),
) -> Scan:
    """A finished scan whose checks (one per source) report these findings."""
    scan = Scan(app_id=app.id, kind="full", trigger="manual", status="running", started_at=utcnow())
    db.add(scan)
    db.flush()
    for source, items in results.items():
        kind = "zap_baseline" if source == "zap" else source
        db.add(Job(kind=kind, scan_id=scan.id, status="done"))
        record_results(db, app, source, items, scan=scan)
    for page, device, score in speed:
        db.add(
            SpeedRun(
                app_id=app.id,
                scan_id=scan.id,
                page_url=page,
                strategy=device,
                score=score,
                lcp_ms=2000.0 + score,
                cls=0.05,
            )
        )
    scan.summary = {"report_scores": scores} if scores else {}
    scan.status = "done"
    scan.finished_at = utcnow()
    db.commit()
    return scan


def _f(check: str, sev: Severity = Severity.medium, path: str = "/") -> FindingIn:
    cat = Category.speed if check.startswith("speed") else Category.security
    return FindingIn(check_id=check, category=cat, severity=sev, title=check, location=URL + path)


def _ids(rows: list[dict[str, Any]]) -> list[str]:
    return [r["check_id"] for r in rows]


def _story(db: Session) -> tuple[App, Scan, Scan]:
    """Scan 0 sees came_back; scan A doesn't (fixed), sees csp, hsts, cookie and a ZAP issue;
    cookie is ignored by a person; scan B sees csp, came_back and a new frame issue, no ZAP."""
    app = _app(db)
    _scan(db, app, {"headers": [_f("headers.xcto")]})
    a = _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.csp"),
                _f("headers.hsts", Severity.critical),
                _f("headers.cookie"),
            ],
            "zap": [_f("zap.40012")],
            "speed": [],
        },
        scores={"groups": {"security": 60, "speed": 80, "email": None}, "overall": 70},
        speed=[
            ("https://shop.example/", "mobile", 70),
            ("https://shop.example/", "desktop", 90),
            ("https://shop.example/old", "mobile", 50),
        ],
    )
    cookie = db.query(Finding).filter_by(check_id="headers.cookie").one()
    set_status(db, cookie, "ignored", "a test cookie")
    db.commit()
    b = _scan(
        db,
        app,
        {
            "headers": [_f("headers.csp"), _f("headers.xcto"), _f("headers.frame", path="/login")],
            "speed": [],
        },
        scores={"groups": {"security": 75, "speed": 78, "email": None}, "overall": 77},
        speed=[("https://shop.example/", "mobile", 82), ("https://shop.example/new", "mobile", 60)],
    )
    return app, a, b


def test_marked_expected_between_reports_is_not_fixed(db: Session) -> None:
    app = _app(db)
    a = _scan(db, app, {"headers": [_f("headers.csp")]})
    set_status(db, db.query(Finding).filter_by(check_id="headers.csp").one(), "expected")
    db.commit()
    b = _scan(db, app, {"headers": [_f("headers.csp")]})
    i = compare_reports(db, a.id, b.id)["issues"]
    assert _ids(i["ignored"]) == ["headers.csp"] and i["fixed"] == []


def test_buckets_scores_speed_and_not_compared(db: Session) -> None:
    app, a, b = _story(db)
    c = compare_reports(db, b.id, a.id)  # either order: the older is before
    assert c["before"]["scan_id"] == a.id and c["after"]["scan_id"] == b.id
    i = c["issues"]
    assert _ids(i["new"]) == ["headers.frame"]
    assert _ids(i["fixed"]) == ["headers.hsts"]
    assert _ids(i["still_open"]) == ["headers.csp"]
    assert _ids(i["came_back"]) == ["headers.xcto"]
    assert _ids(i["ignored"]) == ["headers.cookie"]
    assert i["counts"]["fixed"] == {"critical": 1, "medium": 0, "info": 0, "total": 1}
    # ZAP ran only before: its issue is not compared, never "still open".
    assert c["checks"]["only_before"] == ["Deep scan (ZAP baseline)"]
    assert c["checks"]["only_after"] == []
    assert c["checks"]["issues_not_compared"] == 1
    # Scores as each report kept them; security's checks differ (ZAP), speed's don't.
    groups = {g["key"]: g for g in c["scores"]["groups"]}
    assert groups["security"]["before"] == 60 and groups["security"]["delta"] == 15
    assert groups["security"]["same_checks"] is False
    assert groups["speed"]["delta"] == -2 and groups["speed"]["same_checks"] is True
    assert groups["email"]["delta"] is None
    assert c["scores"]["overall"] == {"before": 70, "after": 77, "delta": 7}
    # Speed: only the page and device both measured.
    pages = c["speed"]["pages"]
    assert [(p["page_url"], p["device"]) for p in pages] == [("https://shop.example/", "mobile")]
    assert pages[0]["before"]["score"] == 70 and pages[0]["after"]["score"] == 82
    assert len(c["speed"]["only_before"]) == 2 and len(c["speed"]["only_after"]) == 1


def test_state_is_as_of_each_report_not_now(db: Session) -> None:
    app, a, b = _story(db)
    # Fixed after B by a later scan: B still shows csp open.
    _scan(db, app, {"headers": []})
    c = compare_reports(db, a.id, b.id)
    assert "headers.csp" in _ids(c["issues"]["still_open"])
    assert c["issues"]["still_open"][0]["status_now"] == "fixed"


def test_api_refusals_members_and_export(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app, a, b = _story(db)
    member, _ = invite_user(admin)
    r = member.get(f"/api/reports/{a.id}/compare/{b.id}")
    assert r.status_code == 200, r.text
    assert r.json()["after"]["report_id"] == f"SF-R-{b.id:04d}"
    assert admin.get(f"/api/reports/{a.id}/compare/{a.id}").status_code == 400
    assert admin.get(f"/api/reports/{a.id}/compare/99999").status_code == 404
    other = _scan(db, _app(db, "https://other.example"), {"headers": []})
    r = admin.get(f"/api/reports/{a.id}/compare/{other.id}")
    assert r.status_code == 400 and "same app" in r.json()["detail"]
    running = Scan(app_id=app.id, kind="full", trigger="manual", status="running")
    db.add(running)
    db.commit()
    r = admin.get(f"/api/reports/{a.id}/compare/{running.id}")
    assert r.status_code == 400 and "finished" in r.json()["detail"]
    md = admin.get(f"/api/reports/{b.id}/compare/{a.id}/export?format=markdown")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert f"compare-{a.id}-{b.id}.md" in md.headers["content-disposition"]
    text = md.text
    assert "## New (1)" in text and "headers.frame" in text and "## Not compared" in text
    assert "| Security (different checks) | 60 | 75 | +15 |" in text
    js = admin.get(f"/api/reports/{a.id}/compare/{b.id}/export?format=json")
    assert js.status_code == 200 and json.loads(js.text)["issues"]["counts"]["new"]["total"] == 1
    assert admin.get(f"/api/reports/{a.id}/compare/{b.id}/export?format=csv").status_code == 422
    assert client().get(f"/api/reports/{a.id}/compare/{b.id}").status_code == 401


def test_mcp_get_scans_compare_to(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app, a, b = _story(db)
    ok, out = _call(c, token, "get_scans", scan_id=b.id, compare_to=a.id)
    assert ok, out
    assert out["before"]["scan_id"] == a.id and _ids(out["issues"]["new"]) == ["headers.frame"]
    ok, err = _call(c, token, "get_scans", compare_to=a.id)
    assert not ok and "needs scan_id" in err
    ok, err = _call(c, token, "get_scans", scan_id=a.id, compare_to=a.id)
    assert not ok and "itself" in err


def test_large_fixture_replayed(db: Session) -> None:
    """The dashboard's large report (37 open issues over 7 checks) as the before report; the after
    report drops every second issue of each check and adds none."""
    data = json.loads(LARGE.read_text())
    app = _app(db, "https://example-shop.com")
    by_source: dict[str, list[FindingIn]] = {}
    for f in data["open"]:
        by_source.setdefault(f["source"], []).append(
            FindingIn(
                check_id=f["check_id"],
                category=Category(f["category"]),
                severity=Severity(f["severity"]),
                title=f["title"],
                location=f["location"],
            )
        )
    scores = {"groups": {g["key"]: g["score"] for g in data["groups"]}, "overall": None}
    a = _scan(db, app, by_source, scores=scores)
    kept = {src: items[::2] for src, items in by_source.items()}
    b = _scan(db, app, kept, scores=scores)
    c = compare_reports(db, a.id, b.id)
    counts = c["issues"]["counts"]
    listed = sum(counts[k]["total"] for k in ("still_open", "fixed"))
    # Host facts and ZAP repeats are left out, as in What changed; everything else is placed.
    assert listed >= 20
    assert counts["new"]["total"] == 0 and counts["came_back"]["total"] == 0
    assert counts["fixed"]["total"] > 0 and counts["still_open"]["total"] > 0
    assert c["checks"]["only_before"] == [] and c["checks"]["issues_not_compared"] == 0
    assert all(g["delta"] in (0, None) for g in c["scores"]["groups"])
    codes = {r["code"] for r in c["issues"]["still_open"] + c["issues"]["fixed"]}
    assert codes <= {f["code"] for f in data["open"]}
