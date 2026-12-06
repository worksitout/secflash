"""Tests for speed on both devices: one scan asks PageSpeed Insights for mobile and desktop with
performance, accessibility and best practices (never SEO), stores per-device scores and passing
audits, turns failing Lighthouse audits into findings with SF-SPD codes, and keeps one finding when
the same audit fails on both devices. CrUX per device. PSI responses come from tests/fixtures/psi.

Uses: worker.jobs.speed, core.codes, respx, the db fixture. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, AppPage, CheckResult, Finding, SpeedRun
from app.services.projects import default_project
from core.codes import resolve
from tests.helpers import client, setup_admin
from worker.jobs.speed import CRUX_URL, PSI_URL, scan_options
from worker.jobs.speed_parse import merge_devices, summarise
from worker.main import run_one

FIX = Path(__file__).parent / "fixtures" / "psi"


def _psi(strategy: str) -> dict[str, Any]:
    return dict(json.loads((FIX / f"{strategy}.json").read_text()))


def test_options_default_to_both_devices_and_three_categories() -> None:
    assert scan_options({}) == (
        ("mobile", "desktop"),
        ("performance", "accessibility", "best-practices"),
    )
    assert scan_options({"strategy": "desktop", "categories": ["seo"]}) == (
        ("desktop",),
        ("performance",),
    )


def test_summary_lists_failing_and_passing_audits() -> None:
    s = summarise(_psi("mobile"))
    assert s["category_scores"] == {"performance": 71, "accessibility": 88, "best-practices": 96}
    failing = {a["id"] for a in s["failing_audits"]["accessibility"]}
    assert failing == {"button-name", "color-contrast"}
    assert "Learn how" not in s["failing_audits"]["accessibility"][0]["description"]
    assert any("alt" in t for t in s["passed_audits"]["accessibility"])
    assert {o["id"] for o in s["opportunities"]} == {"render-blocking-insight"}


@respx.mock
def test_scan_measures_both_devices(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("worker.jobs.speed.check_url_resolved", lambda *_a, **_k: ["1.2.3.4"])
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    app.pages.append(AppPage(url="https://example.com/", label="Home"))
    db.add(app)
    db.commit()
    psi_route = respx.get(PSI_URL).mock(
        side_effect=lambda req: httpx.Response(200, json=_psi(req.url.params["strategy"]))
    )
    phone = {"largest_contentful_paint": {"percentiles": {"p75": 3000}}}
    respx.post(CRUX_URL).mock(
        side_effect=lambda req: (
            httpx.Response(200, json={"record": {"metrics": phone}})
            if json.loads(req.content)["formFactor"] == "PHONE"
            else httpx.Response(404, json={})
        )
    )
    c.post("/api/scans", json={"app_id": app.id, "kinds": ["speed"]})
    while run_one(db):
        pass

    strategies = [call.request.url.params["strategy"] for call in psi_route.calls]
    assert strategies.count("mobile") == 3 and strategies.count("desktop") == 3
    cats = psi_route.calls.last.request.url.params.get_list("category")
    assert cats == ["performance", "accessibility", "best-practices"]
    runs = {r.strategy: r for r in db.query(SpeedRun).filter_by(app_id=app.id)}
    assert runs["mobile"].score == 71 and runs["desktop"].score == 94
    assert runs["desktop"].details["category_scores"]["best-practices"] == 100

    found = {f.check_id: f for f in db.query(Finding).filter_by(app_id=app.id)}
    button = found["speed.a11y.button-name"]
    assert button.evidence["devices"] == ["mobile", "desktop"]  # one finding, both devices
    assert resolve(button.check_id).code == "SF-SPD-203"
    assert found["speed.a11y.color-contrast"].evidence["devices"] == ["mobile"]
    assert found["speed.bp.errors-in-console"].evidence["devices"] == ["mobile"]
    assert found["speed.lcp"].evidence["devices"] == ["mobile"]  # 1.1 s on desktop is fine
    assert found["crux.largest_contentful_paint"].evidence["devices"] == ["mobile"]
    assert not any("seo" in k for k in found)

    data = db.query(CheckResult).filter_by(app_id=app.id, source="speed").one().data
    assert data["strategies"] == ["mobile", "desktop"]
    assert data["crux_by_device"]["desktop"]["origin"] is None
    speed = c.get(f"/api/apps/{app.id}/speed", params={"strategy": "desktop"}).json()
    assert speed["pages"][0]["latest"]["score"] == 94


def test_merge_keeps_one_finding_per_check_and_page() -> None:
    from worker.jobs.speed_parse import audit_findings

    m = audit_findings("https://x/", summarise(_psi("mobile")), "mobile")
    d = audit_findings("https://x/", summarise(_psi("desktop")), "desktop")
    merged = merge_devices(m + d)
    ids = sorted(f.check_id for f in merged)
    assert ids == [
        "speed.a11y.button-name",
        "speed.a11y.color-contrast",
        "speed.bp.errors-in-console",
    ]
    both = next(f for f in merged if f.check_id == "speed.a11y.button-name")
    assert set(both.evidence["per_device"]) == {"mobile", "desktop"}
