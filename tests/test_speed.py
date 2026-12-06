"""Tests for the speed check: PSI summary, median of 3, findings, CrUX, no-key skip, and
the Speed page API, with Google's APIs mocked.

Uses: worker.jobs.speed, respx, the db fixture. Used by: pytest.
"""

import itertools
import threading

import httpx
import respx
from sqlalchemy.orm import Session

from app.services.projects import default_project
from tests.helpers import client, setup_admin
from worker.jobs.speed import (
    CRUX_URL,
    PSI_URL,
    crux_findings,
    pick_median,
    query_crux,
    summarise,
)
from worker.main import run_one


def psi(score: float, lcp: float, tbt: float = 100, cls: float = 0.01) -> dict:
    return {
        "lighthouseResult": {
            "categories": {"performance": {"score": score}},
            "audits": {
                "largest-contentful-paint": {"numericValue": lcp},
                "first-contentful-paint": {"numericValue": 900},
                "total-blocking-time": {"numericValue": tbt},
                "cumulative-layout-shift": {"numericValue": cls},
                "speed-index": {"numericValue": 2000},
                "total-byte-weight": {"numericValue": 2_400_000},
                "uses-optimized-images": {
                    "title": "Properly size images",
                    "displayValue": "2.4 MB",
                    "details": {"type": "opportunity", "overallSavingsMs": 1500},
                },
                "third-party-summary": {
                    "details": {
                        "items": [
                            {
                                "entity": "Google Tag Manager",
                                "transferSize": 90000,
                                "blockingTime": 120,
                            }
                        ]
                    }
                },
            },
        }
    }


def test_summarise_and_median() -> None:
    runs = [summarise(psi(0.4, 5000)), summarise(psi(0.7, 3000)), summarise(psi(0.9, 2000))]
    med = pick_median(runs)
    assert med["score"] == 70 and med["lcp_ms"] == 3000
    assert med["opportunities"][0]["id"] == "uses-optimized-images"
    assert med["third_party"][0]["entity"] == "Google Tag Manager"


def test_crux_findings() -> None:
    out = crux_findings(
        "https://x",
        {
            "largest_contentful_paint": {"percentiles": {"p75": 4500}},
            "cumulative_layout_shift": {"percentiles": {"p75": "0.05"}},
        },
    )
    assert [f.check_id for f in out] == ["crux.largest_contentful_paint"]
    assert out[0].severity == "critical"


def test_no_key_is_skipped_not_failed(db: Session) -> None:
    c = client()
    setup_admin(c)
    from app.models import App, AppPage

    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    app.pages.append(AppPage(url="https://example.com/", label="Home"))
    db.add(app)
    db.commit()
    scan = c.post("/api/scans", json={"app_id": app.id, "kind": "speed"}).json()
    while run_one(db):
        pass
    assert c.get(f"/api/scans/{scan['id']}").json()["status"] == "done"
    assert "Google API key" in c.get(f"/api/apps/{app.id}/speed").json()["skipped"]


@respx.mock
def test_speed_run_with_key(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.put("/api/settings", json={"google_api_key": "AIzaFAKE"}).status_code == 200
    s = c.get("/api/settings").json()
    assert s["secrets_set"]["google_api_key"] is True and "AIzaFAKE" not in str(s)
    from app.models import App, AppPage, Setting

    assert "AIzaFAKE" not in db.get(Setting, "google_api_key").value  # stored encrypted
    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    app.pages.append(AppPage(url="https://example.com/", label="Home"))
    db.add(app)
    db.commit()
    respx.route(host="example.com").pass_through()
    # Mobile and desktop by default: three runs each, side by side (so in any order).
    lock = threading.Lock()
    scores = {
        s: itertools.cycle([psi(0.5, 4500), psi(0.6, 4200), psi(0.55, 4300)])
        for s in ("mobile", "desktop")
    }

    def answer(req: httpx.Request) -> httpx.Response:
        with lock:
            return httpx.Response(200, json=next(scores[req.url.params["strategy"]]))

    respx.get(PSI_URL).mock(side_effect=answer)
    respx.post(CRUX_URL).mock(return_value=httpx.Response(404, json={}))
    c.post("/api/scans", json={"app_id": app.id, "kind": "speed"})
    while run_one(db):
        pass
    data = c.get(f"/api/apps/{app.id}/speed").json()
    page = data["pages"][0]
    assert page["latest"]["score"] == 55 and sorted(page["latest"]["run_scores"]) == [50, 55, 60]
    ids = {i["check_id"] for i in c.get("/api/issues", params={"app_id": app.id}).json()["items"]}
    assert "speed.lcp" in ids and "speed.lh.uses-optimized-images" in ids


@respx.mock
def test_scan_options_choose_strategy_and_categories(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    from app.models import App, AppPage, CheckResult

    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    app.pages.append(AppPage(url="https://example.com/", label="Home"))
    db.add(app)
    db.commit()
    respx.route(host="example.com").pass_through()
    psi_route = respx.get(PSI_URL).mock(return_value=httpx.Response(200, json=psi(0.9, 1500)))
    crux_route = respx.post(CRUX_URL).mock(return_value=httpx.Response(404, json={}))
    c.post(
        "/api/scans",
        json={
            "app_id": app.id,
            "kind": "speed",
            # "x" and "seo" are dropped (SEO is never fetched); desktop is honoured.
            "options": {
                "speed": {
                    "strategy": "desktop",
                    "categories": ["performance", "seo", "accessibility", "x"],
                }
            },
        },
    )
    while run_one(db):
        pass
    req = psi_route.calls.last.request
    assert req.url.params.get("strategy") == "desktop"
    assert req.url.params.get_list("category") == ["performance", "accessibility"]
    import json as _json

    assert _json.loads(crux_route.calls.last.request.content)["formFactor"] == "DESKTOP"
    res = db.query(CheckResult).filter_by(app_id=app.id, source="speed").one()
    assert res.data["strategy"] == "desktop"
    assert res.data["categories"] == ["performance", "accessibility"]


@respx.mock
def test_google_errors_never_contain_the_key(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    from app.models import App, CheckResult, Job

    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    db.add(app)
    db.commit()
    respx.route(host="example.com").pass_through()
    respx.get(PSI_URL).mock(return_value=httpx.Response(200, json=psi(0.9, 1500)))
    respx.post(CRUX_URL).mock(return_value=httpx.Response(500, json={}))
    c.post("/api/scans", json={"app_id": app.id, "kind": "speed"})
    while run_one(db):
        pass
    res = db.query(CheckResult).filter_by(app_id=app.id, source="speed").one()
    assert res.data["errors"] and "AIzaFAKE" not in str(res.data)
    assert "AIzaFAKE" not in c.get(f"/api/apps/{app.id}/speed").text
    assert all("AIzaFAKE" not in (j.last_error or "") for j in db.query(Job))


@respx.mock
def test_crux_not_turned_on_is_quiet() -> None:
    """Real-visitor data is optional: a key without the CrUX API (403) just has none, like a site
    with too few visits (404). It is never reported as a problem."""
    for status in (403, 404):
        respx.post(CRUX_URL).mock(return_value=httpx.Response(status, json={}))
        with httpx.Client() as c:
            assert query_crux(c, "k") is None
