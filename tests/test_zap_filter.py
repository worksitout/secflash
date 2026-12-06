"""Tests for zap_filter: ZAP's "header not set" alerts on firewall challenge pages and non-HTML
files, or on URLs where the same scan's headers check saw the header, are left out; real missing
headers stay. Unit tests on a report shaped like a real full scan of a site behind Vercel
(Vercel challenged ZAP), then whole scans with the headers check and a fake ZAP on the good and
bad fake sites.

Uses: worker.jobs.zap_filter, tests.conftest (fake_zap), tests.site.server. Used by: pytest.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import CheckResult
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.zap_filter import clean, norm_url
from worker.main import run_one

SITE = "https://shop.example.com"
CSP = "default-src 'self'; frame-ancestors 'none'"
PAGE = {
    "url": SITE + "/",
    "final_url": SITE + "/",
    "redirects": [],
    "headers": {
        "content-security-policy": CSP,
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
    },
}


def _inst(uri: str, param: str | None = None, evidence: str | None = None) -> dict[str, Any]:
    return {"uri": uri, "method": "GET", "param": param or "", "evidence": evidence or ""}


def _alert(pid: str, name: str, instances: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "pluginid": pid,
        "name": name,
        "riskcode": "2",
        "confidence": "3",
        "instances": instances,
    }


def _report(*alerts: dict[str, Any]) -> dict[str, Any]:
    return {"site": [{"@name": SITE, "alerts": list(alerts)}]}


def _scan1_report() -> dict[str, Any]:
    """What ZAP's full scan of a site behind Vercel reported while Vercel challenged it."""
    four = [SITE, SITE + "/", SITE + "/robots.txt", SITE + "/sitemap.xml"]
    return _report(
        _alert("10038", "Content Security Policy (CSP) Header Not Set", [_inst(u) for u in four]),
        _alert("10035", "Strict-Transport-Security Header Not Set", [_inst(u) for u in four]),
        _alert(
            "10096",
            "Timestamp Disclosure - Unix",
            [
                _inst(SITE, evidence="1792209396"),
                _inst(SITE, "X-Vercel-Challenge-Token", "1792209396"),
                _inst(SITE + "/", "X-Vercel-Challenge-Token", "1792209397"),
            ],
        ),
        _alert("10021", "X-Content-Type-Options Header Missing", [_inst(SITE + "/logo.png")]),
        _alert("10055", "CSP: Wildcard Directive", [_inst(SITE + "/", "Content-Security-Policy")]),
    )


def _alerts(report: dict[str, Any]) -> dict[str, list[str]]:
    return {
        a["pluginid"]: [i["uri"] for i in a["instances"]]
        for s in report["site"]
        for a in s["alerts"]
    }


def test_header_alerts_on_a_challenged_site_are_left_out() -> None:
    out = clean(_scan1_report(), [PAGE])
    kept = _alerts(out.report)
    assert "10038" not in kept and "10035" not in kept  # the headers check saw both
    assert kept["10096"] == [SITE]  # the challenge token's timestamp is the firewall's
    assert kept["10021"] == [SITE + "/logo.png"]  # never checked by the headers check
    assert kept["10055"] == [SITE + "/"]  # not a "missing header" alert
    assert out.dropped == {"10038": 4, "10035": 4, "10096": 2}
    assert out.block is not None and (out.block.vendor, out.block.kind) == ("Vercel", "challenge")
    assert out.challenged == [SITE + "/"]  # https://shop.example.com and / are one URL


def test_without_the_headers_check_challenge_pages_and_non_html_still_go() -> None:
    out = clean(_scan1_report(), None)
    kept = _alerts(out.report)
    assert "10038" not in kept  # / was a challenge page, robots.txt and sitemap.xml aren't HTML
    assert kept["10035"] == [SITE + "/robots.txt", SITE + "/sitemap.xml"]  # HSTS isn't HTML-only


def test_a_real_missing_header_stays() -> None:
    bare = {**PAGE, "headers": {"x-frame-options": "DENY"}}
    report = _report(
        _alert("10038", "Content Security Policy (CSP) Header Not Set", [_inst(SITE + "/")]),
        _alert("10020", "Missing Anti-clickjacking Header", [_inst(SITE + "/")]),
        _alert("10020", "Missing Anti-clickjacking Header", [_inst(SITE + "/account")]),
    )
    out = clean(report, [bare])
    assert _alerts(out.report) == {"10038": [SITE + "/"], "10020": [SITE + "/account"]}
    assert out.block is None and out.challenged == []
    # frame-ancestors in the CSP counts as anti-clickjacking.
    with_fa = {**PAGE, "url": SITE + "/account", "final_url": SITE + "/account"}
    assert out.dropped == {"10020": 1}
    assert "10020" not in _alerts(clean(report, [bare, with_fa]).report)


def test_other_alerts_of_a_header_rule_are_kept() -> None:
    report = _report(_alert("10035", "Strict-Transport-Security Disabled", [_inst(SITE + "/")]))
    assert _alerts(clean(report, [PAGE]).report) == {"10035": [SITE + "/"]}


def test_norm_url() -> None:
    assert norm_url("HTTPS://Site.Example") == "https://site.example/"
    assert norm_url("https://site.example/a?b=1#c") == "https://site.example/a?b=1"


def _scan(db: Session, fake_zap: dict[str, Any], site: FakeSite) -> tuple[Any, int, int]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
    fake_zap["base"] = site.url
    fake_zap["runs"] = [({"10038": "Content Security Policy (CSP) Header Not Set"}, {})]
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers", "zap_baseline"]})
    assert r.status_code == 201, r.json()
    while run_one(db):
        pass
    return c, app_id, r.json()["id"]


def test_zap_agrees_with_the_headers_check_on_the_good_site(
    db: Session, fake_zap: dict[str, Any], good_app: FakeSite
) -> None:
    c, app_id, scan_id = _scan(db, fake_zap, good_app)
    items = c.get("/api/issues", params={"app_id": app_id}).json()["items"]
    assert not [i for i in items if i["check_id"] == "zap.10038"]
    zap = db.query(CheckResult).filter_by(scan_id=scan_id, source="zap").one()
    assert zap.data["filtered"] == {"10038": 1} and zap.data["host_block"] is None


def test_a_site_without_csp_keeps_zaps_alert(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite
) -> None:
    c, app_id, _ = _scan(db, fake_zap, bad_app)
    items = c.get("/api/issues", params={"app_id": app_id}).json()["items"]
    ids = {i["check_id"] for i in items}
    assert "zap.10038" in ids and "headers.csp_missing" in ids
