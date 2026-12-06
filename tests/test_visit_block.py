"""Tests that a page visit the site's firewall blocked is never read as the site: the detector
(core.host_block.visit_block) per vendor and the cases that are not a block (the app's own 403
login wall, a page with no scripts), then a real visit against the fake test site answering every
page with a vendor's challenge: nothing reported clean, older issues stay open, the stored
inventory keeps the last good visit, and the pages say couldn't check.

Uses: core.host_block, worker.jobs.page_visit, the api, the fake test site, Chromium.
Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding, FindingEvent, InventoryItem
from core.host_block import visit_block
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from tests.site.vendors import LOGIN_WALL, NO_SCRIPTS
from worker.jobs.page_visit import visit
from worker.main import run_one

VERCEL_JS = "https://site.example/.well-known/vercel/security/static/challenge.v2.min.js"
CF_ORCHESTRATE = "https://site.example/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"
CF_DETECTIONS = "https://site.example/cdn-cgi/challenge-platform/scripts/jsd/main.js"
OWN_JS = "https://site.example/_next/static/chunks/main.js"
READERS = ("page_visit", "js_checks", "re_static", "re_probe", "cors")


@pytest.mark.parametrize(
    ("status", "headers", "scripts", "vendor"),
    [
        # The live case: 403, Vercel's header, and the challenge file as the only script.
        (403, {"x-vercel-mitigated": "challenge"}, [VERCEL_JS], "Vercel"),
        # No header that names it: the scripts alone give the challenge page away, at any status.
        (403, {}, [VERCEL_JS], "Vercel"),
        (200, {}, [VERCEL_JS], "Vercel"),
        (503, {"cf-ray": "1"}, [CF_ORCHESTRATE], "Cloudflare"),
        (200, {}, [CF_ORCHESTRATE], "Cloudflare"),
        (403, {}, [CF_DETECTIONS], "Cloudflare"),
        (202, {"x-amzn-waf-action": "challenge"}, [], "AWS WAF"),
        (405, {}, ["https://abc.eu-west-1.token.awswaf.com/abc/def/challenge.js"], "AWS WAF"),
        (403, {}, ["https://site.example/_sec/cp_challenge/sec-cpt-4-3.js"], "Akamai"),
        (403, {}, ["https://site.example/_Incapsula_Resource?SWJIYLWA=1"], "Imperva"),
        (403, {"x-datadome": "protected"}, [], "DataDome"),
        (200, {}, ["https://ct.captcha-delivery.com/c.js"], "DataDome"),
        (429, {}, [OWN_JS], ""),  # a plain rate limit names no vendor
    ],
)
def test_a_challenge_page_is_a_block(
    status: int, headers: dict[str, str], scripts: list[str], vendor: str
) -> None:
    block = visit_block(status, headers, b"<html></html>", scripts)
    assert block is not None and block.vendor == vendor


@pytest.mark.parametrize(
    ("status", "headers", "scripts"),
    [
        (200, {}, []),  # a site with no scripts
        (200, {"x-vercel-id": "fra1::1"}, []),  # the same on Vercel
        (403, {}, [OWN_JS]),  # the app's own 403 (a login wall) with its own code
        (401, {"x-vercel-id": "fra1::1"}, [OWN_JS]),
        (403, {"cf-ray": "1"}, []),  # the app's own bare 403 behind Cloudflare
        (200, {"cf-ray": "1"}, [CF_DETECTIONS]),  # Cloudflare's script on an ordinary page
        (200, {}, ["https://abc.eu-west-1.sdk.awswaf.com/abc/def/challenge.js"]),
        (403, {}, [CF_DETECTIONS, OWN_JS]),  # a refusal that still carries the site's code
        (200, {}, [VERCEL_JS, OWN_JS]),
        (503, {}, []),  # the site is down: not a firewall
    ],
)
def test_the_sites_own_answer_is_not_a_block(
    status: int, headers: dict[str, str], scripts: list[str]
) -> None:
    assert visit_block(status, headers, b"<html><h1>Forbidden</h1></html>", scripts) is None


@pytest.mark.parametrize(
    ("pose", "vendor"),
    [
        ("vercel", "Vercel"),
        ("cloudflare", "Cloudflare"),
        ("aws", "AWS WAF"),
        ("akamai", "Akamai"),
        ("datadome", "DataDome"),
        ("imperva", "Imperva"),
        ("checkpoint", "Vercel"),
    ],
)
def test_the_browser_sees_each_vendors_challenge(allow_local: None, pose: str, vendor: str) -> None:
    with FakeSite("bad") as site:
        site.changes["challenge"] = pose
        v = visit(site.url + "/", "127.0.0.1", [])
    assert v["block"]["vendor"] == vendor
    assert "scripts" not in v and "cookies" not in v  # nothing of the challenge page is read


def test_a_login_wall_and_a_bare_page_are_visited(allow_local: None) -> None:
    with FakeSite("bad") as site:
        site.changes.update(status=403, home_html=LOGIN_WALL)
        wall = visit(site.url + "/", "127.0.0.1", [])
        site.changes.update(status=200, home_html=NO_SCRIPTS)
        bare = visit(site.url + "/", "127.0.0.1", [])
    assert wall["block"] is None and wall["status"] == 403 and wall["sensitive"] is True
    assert [s["url"].rsplit("/", 1)[1] for s in wall["scripts"]] == ["app.js"]
    assert bare["block"] is None and bare["scripts"] == []


def _scan(c, db: Session, app_id: int) -> int:  # type: ignore[no-untyped-def]
    kinds = ["page_visit", "re_probe", "cors"]
    scan_id = int(c.post("/api/scans", json={"app_id": app_id, "kinds": kinds}).json()["id"])
    while run_one(db):
        pass
    db.expire_all()
    return scan_id


def _newest(db: Session, app_id: int, source: str) -> CheckResult:
    return (
        db.query(CheckResult)
        .filter_by(app_id=app_id, source=source)
        .order_by(CheckResult.id.desc())
        .first()
    )


def test_a_blocked_visit_keeps_the_last_good_picture(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    _scan(c, db, app_id)
    open_before = {f.id for f in db.query(Finding).filter_by(app_id=app_id, status="open")}
    inventory_before = c.get(f"/api/apps/{app_id}/inventory").json()
    scores_before = c.get(f"/api/apps/{app_id}/summary").json()["scores"]
    libs_before = db.query(InventoryItem).filter_by(source_id=app_id).count()
    assert open_before and inventory_before["endpoints"] and inventory_before["third_parties"]
    assert inventory_before["visit_block"] is None

    bad_app.changes["challenge"] = "vercel"
    scan_id = _scan(c, db, app_id)

    # Every check that builds on the visit saved "blocked" and nothing else: no pass, no finding.
    for source in READERS:
        data = _newest(db, app_id, source).data
        assert set(data) == {"blocked"}, source
        assert data["blocked"]["vendor"] == "Vercel"
    # Older issues stay open and nothing was closed by the challenge page.
    open_after = {f.id for f in db.query(Finding).filter_by(app_id=app_id, status="open")}
    assert open_after == open_before
    fixed = db.query(FindingEvent).filter_by(kind="fixed").count()
    assert fixed == 0
    assert db.query(InventoryItem).filter_by(source_id=app_id).count() == libs_before

    # Inventory keeps the last good visit and says the newest one was blocked.
    inventory = c.get(f"/api/apps/{app_id}/inventory").json()
    assert inventory["endpoints"] == inventory_before["endpoints"]
    assert inventory["third_parties"] == inventory_before["third_parties"]
    block = inventory["visit_block"]
    assert block["vendor"] == "Vercel" and block["last_good_at"]
    assert block["text"] == "Couldn't check: Vercel's firewall blocked the visit."
    assert block["settings"] == f"/apps/{app_id}/settings#custom-header"
    data_map = c.get(f"/api/apps/{app_id}/inventory/data-map").json()
    assert data_map["visited"] is True and data_map["blocked"]["vendor"] == "Vercel"

    # Exposure: an answer is Yes (an older open issue) or couldn't check, never No.
    re = c.get(f"/api/apps/{app_id}/re").json()
    assert re["blocked"]["vendor"] == "Vercel"
    assert [g for g in re["gives_away"] if g["exposed"] is False] == []
    assert any(g["exposed"] is True for g in re["gives_away"])
    assert all(g["note"] for g in re["gives_away"] if g["exposed"] is None)
    summary = c.get(f"/api/apps/{app_id}/summary").json()
    assert summary["visit_block"]["vendor"] == "Vercel"
    assert summary["scores"] == scores_before  # couldn't check moves no score

    # The report: each of those checks couldn't check, and no subgroup they feed lists a pass.
    report = c.get(f"/api/reports/{scan_id}").json()
    ran = {r["kind"]: r["outcome"] for r in report["ran"]}
    for source in READERS:
        assert (ran[source]["kind"], ran[source]["label"]) == ("blocked", "Couldn't check")
        assert ran[source]["action"]["to"] == f"/apps/{app_id}/settings#custom-header"
    for group in report["groups"]:
        for sub in group["subgroups"]:
            assert sub["ran"] is False and sub["passed"] == [] and sub["empty"] is None
            assert sub["outcome"]["label"] == "Couldn't check"
        # No score from a report that saw only the firewall's page, and it says why.
        assert group["score"] is None and group["basis"]["ran"] == 0
        assert group["no_score"].startswith("No score. Vercel's firewall blocked the visit")


def test_a_site_blocked_from_the_first_visit_has_no_picture(db: Session, allow_local: None) -> None:
    with FakeSite("bad") as site:
        site.changes["challenge"] = "cloudflare"
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        _scan(c, db, app_id)
    assert db.query(Finding).filter_by(app_id=app_id).count() == 0
    inventory = c.get(f"/api/apps/{app_id}/inventory").json()
    assert inventory["endpoints"] == [] and inventory["third_parties"] == []
    assert inventory["visit_block"]["vendor"] == "Cloudflare"
    assert inventory["visit_block"]["last_good_at"] is None
    data_map = c.get(f"/api/apps/{app_id}/inventory/data-map").json()
    assert data_map["visited"] is False and data_map["blocked"]["vendor"] == "Cloudflare"
    re = c.get(f"/api/apps/{app_id}/re").json()
    assert re["score"] is None and re["checked"] is False
    assert {g["exposed"] for g in re["gives_away"]} == {None}
    assert c.get(f"/api/apps/{app_id}/summary").json()["scores"]["re_exposure"] is None
