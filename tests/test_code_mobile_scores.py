"""Tests that store rules (app store readiness, category "store") never move a score or a count:
the area scores and the report's Security score ignore them, their points are zero, and they show
in the report in their own subgroup. Also that the Inventory tech stack lists the mobile
framework the code scan found.

Uses: core.scoring, app.services (inventory_stack, findings), the API client. Used by: pytest.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from app.services.findings import record_results
from app.services.inventory_stack import build
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity
from core.scoring import AREA_CATEGORIES, finding_points, scores
from tests.helpers import client, setup_admin
from tests.report_scenario_data import F, headers_findings
from tests.report_scenarios import make_app, run_scan


def _store(kind: str = "account_deletion") -> FindingIn:
    return FindingIn(
        check_id=f"code.store.{kind}",
        category=Category.store,
        severity=Severity.info,
        title="App lets people sign up but shows no way to delete the account: app/sign-up.tsx",
        location=f"me/app/app/sign-up.tsx#{kind}",
        evidence={"file": "app/sign-up.tsx", "line": 3},
    )


def test_no_area_takes_points_for_the_store_category() -> None:
    assert all("store" not in cats for cats in AREA_CATEGORIES.values())
    base = [("security", "critical"), ("email", "medium")]
    with_store = [*base, ("store", "info"), ("store", "info"), ("store", "medium")]
    assert scores(with_store, 90, 1.0, True) == scores(base, 90, 1.0, True)
    assert finding_points("security", "code.store.target_sdk", "info") == 0
    assert finding_points("security", "code.mobile.cleartext", "medium") == 8


def test_a_store_finding_does_not_change_the_app_scores(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
    )
    db.add(app)
    db.commit()
    record_results(
        db, app, "headers", [F("headers.hsts_missing", Severity.critical, "Missing HSTS")]
    )
    db.commit()
    before = c.get(f"/api/apps/{app.id}/summary").json()["scores"]
    record_results(db, app, "code_scan", [_store(), _store("target_sdk")])
    db.commit()
    after = c.get(f"/api/apps/{app.id}/summary").json()["scores"]
    assert before["security"] == after["security"] and before["overall"] == after["overall"]


def _security(report: dict[str, Any]) -> dict[str, Any]:
    return next(g for g in report["groups"] if g["key"] == "security")


def test_the_report_shows_store_rules_apart_and_keeps_the_security_score(db: Session) -> None:
    c = client()
    setup_admin(c)
    plain = run_scan(db, make_app(db), {"headers": headers_findings(), "code_scan": []})
    app = make_app(db, "https://other.example")
    with_store = run_scan(
        db, app, {"headers": headers_findings(), "code_scan": [_store(), _store("target_sdk")]}
    )
    a = _security(c.get(f"/api/reports/{plain.id}").json())
    b = _security(c.get(f"/api/reports/{with_store.id}").json())
    assert a["score"] == b["score"] and a["counts"] == b["counts"]
    store = next(s for s in b["subgroups"] if s["number"] == 900)
    assert store["name"] == "Store rules" and {r["code"] for r in store["rows"]} == {
        "SF-SEC-901",
        "SF-SEC-906",
    }


def test_the_tech_stack_names_the_mobile_framework_the_scan_found() -> None:
    rows = build(
        [],
        {
            "code_scan": {
                "mobile": [
                    {"framework": "Expo", "path": "."},
                    {"framework": "Flutter", "path": "apps/m"},
                ]
            }
        },
    )
    assert {"what": "Mobile framework", "found": "Expo", "how": "Repo scan"} in rows
    assert {"what": "Mobile framework", "found": "Flutter", "how": "Repo scan, in apps/m"} in rows
    assert build([], {"code_scan": {"mobile": []}}) == []
