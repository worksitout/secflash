"""Tests that a score says what it rests on: each report group's basis (how many of its checks
looked), no score with the reason when the checks that carry the group couldn't run, the figures
a scan keeps when it closes, and the app summary's basis, which a later report that couldn't
look doesn't move.

Uses: tests.report_scenarios, app.services (reports, score_basis), the API client. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models import App, Scan
from app.services.score_basis import score_basis
from tests.helpers import client, setup_admin
from tests.report_scenario_data import F, M, headers_findings
from tests.report_scenarios import build, make_app, run_scan

BLOCK = {"blocked": {"vendor": "Vercel", "kind": "challenge", "evidence": "x-vercel-mitigated"}}
VISIT = ("page_visit", "js_checks", "re_static")


def _group(report: dict[str, Any], key: str) -> dict[str, Any]:
    return next(g for g in report["groups"] if g["key"] == key)


def _blocked_scan(db: Session, app: App, **kw: Any) -> Scan:
    """Headers, TLS and exposed files looked; the visit and what reads it met the firewall."""
    found: dict[str, list[Any]] = {"headers": headers_findings(), "tls": [], "exposed": []}
    return run_scan(
        db, app, found | {k: [] for k in VISIT}, data={k: BLOCK for k in VISIT}, kind="full", **kw
    )


def test_a_full_report_says_how_many_checks_each_score_rests_on(db: Session) -> None:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    report = c.get(f"/api/reports/{scan.id}").json()
    for group in report["groups"]:
        basis = group["basis"]
        assert 0 < basis["ran"] <= basis["of"] and basis["carried"] is True
        assert group["no_score"] is None and group["score"] is not None
    kept = db.get(Scan, scan.id).summary["report_scores"]
    assert set(kept["basis"]) == {"security", "exposure", "speed", "email"}
    assert kept["no_score"] == {}
    basis = c.get(f"/api/apps/{scan.app_id}/summary").json()["score_basis"]
    assert basis["security"]["scan_id"] == scan.id
    assert basis["security"]["ran"] == _group(report, "security")["basis"]["ran"]


def test_no_score_when_the_checks_that_carry_the_group_couldnt_run(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = make_app(db)
    scan = _blocked_scan(db, app)
    report = c.get(f"/api/reports/{scan.id}").json()
    exposure = _group(report, "exposure")
    # Exposed files looked, but the frontend was never read: no Exposure score.
    assert exposure["score"] is None
    assert exposure["basis"] == {"ran": 1, "of": 4, "carried": True}
    assert exposure["no_score"] == (
        "No score. Vercel's firewall blocked the visit (x-vercel-mitigated)."
    )
    # Security keeps a score (the headers check looked) and says it rests on part of its checks.
    security = _group(report, "security")
    assert security["score"] is not None and security["no_score"] is None
    assert security["basis"] == {"ran": 3, "of": 5, "carried": True}
    assert report["overall"]["groups_counted"] == 1
    kept = db.get(Scan, scan.id).summary["report_scores"]
    assert kept["groups"]["exposure"] is None and "exposure" in kept["no_score"]
    # The app: no report ever scored Exposure, so it has none, with the reason.
    summary = c.get(f"/api/apps/{app.id}/summary").json()
    assert summary["scores"]["re_exposure"] is None
    assert summary["score_basis"]["re_exposure"]["no_score"].startswith("No score. Vercel")
    assert summary["score_basis"]["security"] == {"ran": 3, "of": 5, "scan_id": scan.id}


def test_a_report_that_couldnt_look_doesnt_move_the_apps_basis(db: Session) -> None:
    c = client()
    setup_admin(c)
    good = build(db, "full")
    app = db.get(App, good.app_id)
    blocked = _blocked_scan(db, app)
    after = c.get(f"/api/apps/{app.id}/summary").json()
    # Exposure still stands on the report that read the frontend, and keeps a score. (That a
    # blocked visit closes no issue, so moves no score, is tests/test_visit_block.py.)
    assert after["score_basis"]["re_exposure"]["scan_id"] == good.id
    assert after["scores"]["re_exposure"] is not None
    # Security's newest basis is the blocked report: fewer of its checks looked.
    assert after["score_basis"]["security"]["scan_id"] == blocked.id


def test_a_code_scan_alone_is_not_the_basis_of_the_security_score(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = make_app(db)
    full = run_scan(db, app, {"headers": headers_findings(), "tls": []}, ago=timedelta(hours=2))
    run_scan(db, app, {"code_scan": [F("code.x", M, "A pattern")]}, trigger="commit")
    assert score_basis(db, app.id)["security"]["scan_id"] == full.id


def test_an_older_report_without_the_figures_shows_its_score_as_before(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = make_app(db)
    old = run_scan(db, app, {"headers": headers_findings()}, ago=timedelta(days=2))
    summary = dict(old.summary)
    summary["report_scores"] = {k: summary["report_scores"][k] for k in ("groups", "overall")}
    old.summary = summary
    db.commit()
    run_scan(db, app, {"headers": headers_findings()})
    security = _group(c.get(f"/api/reports/{old.id}").json(), "security")
    assert security["score"] is not None and security["basis"] is None
