"""Tests for the Playwright page visit against the fake test site: scripts and owners,
cookie flags, third-party cookies before consent, mixed content, blocked internal requests,
and new-script findings on the second visit.

Uses: worker.jobs.page_visit, worker.jobs.page_findings, the fake test site, Chromium.
Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from app.models import App, CheckResult
from core.targets import TargetBlocked
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.entities import entity_for, is_third_party, site_key
from worker.jobs.page_findings import mixed_content_findings, script_findings
from worker.jobs.page_visit import Guard, visit
from worker.main import run_one


def test_entities_and_site_key() -> None:
    assert entity_for("www.googletagmanager.com")["name"] == "Google Tag Manager"
    assert entity_for("stats.g.doubleclick.net")["company"] == "Google"
    assert entity_for("example.org") is None
    assert site_key("a.b.example.co.uk") == "example.co.uk"
    assert not is_third_party("cdn.example.com", "www.example.com")
    assert is_third_party("connect.facebook.net", "example.com")


def test_guard_blocks_internal_without_dev() -> None:
    g = Guard([])
    assert g.allows("data:text/plain,hi")
    assert not g.allows("http://169.254.169.254/latest")
    assert not g.allows("http://127.0.0.1:5432/")
    assert len(g.blocked) == 2


def test_guard_checks_redirects(allow_local: None, bad_app: FakeSite) -> None:
    # Playwright's route handler only sees the first URL of a redirect chain, so the
    # guard has to follow redirects itself (page navigation and subresources).
    metadata = "http://169.254.169.254/latest/meta-data/"
    with pytest.raises(TargetBlocked, match="169.254.169.254"):
        visit(bad_app.url + "/to-metadata", "127.0.0.1", [])
    v = visit(bad_app.url + "/script-redirect", "127.0.0.1", [])
    assert metadata in v["blocked"]
    assert v["scripts"] == []


def test_mixed_content_and_new_scripts() -> None:
    reqs = [
        {"url": "http://x.example/a.js", "type": "script"},
        {"url": "https://x.example/b.css", "type": "stylesheet"},
    ]
    out = mixed_content_findings("https://s/", "https://s/", reqs)
    assert out[0].severity == "critical"
    assert mixed_content_findings("http://s/", "http://s/", reqs) == []
    scripts = [
        {
            "host": "evil.example",
            "third_party": True,
            "in_main_frame": True,
            "url": "https://evil.example/x.js",
            "owner": "",
            "bytes": 10,
        }
    ]
    ids = {f.check_id for f in script_findings("https://s/checkout", True, scripts, set())}
    assert ids == {"scripts.new_third_party", "scripts.third_party_on_sensitive_page"}
    assert script_findings("https://s/", False, scripts, None) == []  # first visit: no baseline


def test_visit_fake_app(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    res = (
        db.query(CheckResult)
        .filter_by(app_id=app["id"], source="page_visit")
        .order_by(CheckResult.id.desc())
        .first()
    )
    assert res is not None, "page visit did not store a result"
    page = res.data["pages"][0]
    urls = {s["url"].rsplit("/", 1)[1] for s in page["scripts"]}
    assert {"jquery-1.12.4.min.js", "app.js", "tracker.js"} <= urls
    tracker = next(s for s in page["scripts"] if s["url"].endswith("tracker.js"))
    assert tracker["third_party"] is True
    assert any(c["name"] == "session" for c in page["cookies"])
    assert page["sensitive"] is True  # has a password field
    assert len(res.data["js_files"]) >= 3
    issues = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    ids = {i["check_id"] for i in issues}
    assert "cookies.weak_flags" in ids
    assert "scripts.third_party_on_sensitive_page" in ids
    assert "privacy.browser_storage" in ids  # the fake site keeps a token in localStorage
    stored = {i["key"]: i["kind"] for i in page["storage"]}
    assert stored["auth_token"] == "jwt" and stored["profile"] == "email"


def test_new_key_page_is_a_first_visit(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    # A page the last visit didn't cover has no baseline: its scripts aren't "new".
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    pages = [bad_app.url + "/", bad_app.url + "/checkout"]
    assert c.patch(f"/api/apps/{app['id']}", json={"key_pages": pages}).status_code == 200
    db.expire_all()  # the api changed the pages in its own session
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    issues = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    assert not [i for i in issues if i["check_id"] == "scripts.new_third_party"]


def test_browser_storage_is_classified_without_keeping_values() -> None:
    from worker.jobs.page_findings import storage_findings, storage_items

    items = storage_items(
        {
            "local": {
                "auth_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.ZmFrZXNpZ25hdHVyZQ",
                "theme": "dark",
            },
            "session": {"profile": "jane.doe@example.com", "api_key": "x" * 20},
        }
    )
    kinds = {i["key"]: i["kind"] for i in items}
    assert kinds == {"auth_token": "jwt", "theme": "other", "profile": "email", "api_key": "token"}
    (f,) = storage_findings("https://s/", items)
    assert f.check_id == "privacy.browser_storage" and f.severity == "medium"
    assert "jane.doe" not in str(f.evidence) and "eyJ" not in str(f.evidence)
    assert (
        storage_findings("https://s/", [{"area": "local", "key": "theme", "kind": "other"}]) == []
    )


def test_data_flow_and_outside_eu(monkeypatch: pytest.MonkeyPatch) -> None:
    import worker.jobs.page_findings as pv

    monkeypatch.setattr(pv, "country", lambda ip: {"1.1.1.1": "US", "2.2.2.2": "DE"}.get(ip))
    reqs = [
        {"host": "www.googletagmanager.com", "third_party": True},
        {"host": "www.googletagmanager.com", "third_party": True},
        {"host": "cdn.example.de", "third_party": True},
        {"host": "shop.example", "third_party": False},
    ]
    flows = pv.data_flow(reqs, {"www.googletagmanager.com": "1.1.1.1", "cdn.example.de": "2.2.2.2"})
    by_host = {f["host"]: f for f in flows}
    assert set(by_host) == {"www.googletagmanager.com", "cdn.example.de"}
    gtm = by_host["www.googletagmanager.com"]
    assert gtm["country"] == "US" and gtm["in_eu"] is False and gtm["requests"] == 2
    assert gtm["company"] == "Google"
    assert by_host["cdn.example.de"]["in_eu"] is True
    (f,) = pv.outside_eu_finding("https://shop.example", flows)
    assert f.check_id == "privacy.data_outside_eu" and "1 company" in f.title
    assert pv.outside_eu_finding("https://shop.example", [by_host["cdn.example.de"]]) == []


def test_page_visit_honors_scope(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    # An excluded key page is not visited; the others still are.
    c = client()
    setup_admin(c)
    app_id = c.post(
        "/api/apps",
        json={"url": bad_app.url, "key_pages": [bad_app.url + "/", bad_app.url + "/checkout"]},
    ).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    app.scope_exclude = "/checkout"
    db.commit()
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["page_visit"]})
    while run_one(db):
        pass
    result = db.query(CheckResult).filter_by(app_id=app_id, source="page_visit").one()
    visited = [p["url"] for p in result.data["pages"]]
    assert visited  # the home page was visited
    assert any(u.endswith("/") for u in visited)
    assert not any(u.endswith("/checkout") for u in visited)
