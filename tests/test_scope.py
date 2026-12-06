"""Scan scope: the include/exclude path matcher (core.scope), that App settings persists and
cleans the patterns, and that every check following the scope (headers, page visit, ZAP) skips
excluded paths without closing their issues.

Uses: core.scope, the API client, the fake test site, a fake zap-control. Used by: pytest.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from core.scope import in_scope, outside_scope, parse_patterns, split_by_scope
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.main import run_one


def test_parse_patterns_splits_and_cleans() -> None:
    assert parse_patterns("/a\n/b , /c\n\n  # note\n /d ") == ["/a", "/b", "/c", "/d"]
    assert parse_patterns("") == []
    assert parse_patterns(None) == []


def test_empty_include_means_everything() -> None:
    assert in_scope("https://x.example/anything", [], [])
    assert in_scope("https://x.example/", [], [])


def test_exclude_wins_and_covers_subpaths() -> None:
    # "/admin" also covers everything under it, without a trailing wildcard.
    assert not in_scope("https://x.example/admin", [], ["/admin"])
    assert not in_scope("https://x.example/admin/users", [], ["/admin"])
    assert in_scope("https://x.example/about", [], ["/admin"])
    # exclude beats include
    assert not in_scope("https://x.example/admin/x", ["/*"], ["/admin"])


def test_matching_is_case_sensitive() -> None:
    # URL paths are case-sensitive, and so is the Linux server; keep it deterministic.
    assert not in_scope("https://x.example/admin", [], ["/admin"])  # excluded
    assert in_scope("https://x.example/ADMIN", [], ["/admin"])  # different case, not excluded


def test_trailing_slash_pattern_still_covers_the_bare_section() -> None:
    assert not in_scope("https://x.example/admin", [], ["/admin/"])
    assert not in_scope("https://x.example/admin/x", [], ["/admin/"])


def test_no_false_prefix_match() -> None:
    # "/admin" must not swallow "/administrator"
    assert in_scope("https://x.example/administrator", [], ["/admin"])


def test_include_glob_limits_scope() -> None:
    inc = ["/shop/*", "/"]
    assert in_scope("https://x.example/", inc, [])
    assert in_scope("https://x.example/shop/item/5", inc, [])
    assert not in_scope("https://x.example/blog/post", inc, [])
    # wildcard extensions work too
    assert in_scope("https://x.example/files/a.pdf", ["*.pdf"], [])


def test_scope_persists_and_is_cleaned_via_api(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://scope.example"}).json()["id"]
    r = c.patch(
        f"/api/apps/{app_id}",
        json={"scope_include": "/shop/*\n\n # comment\n/ , /cart", "scope_exclude": "/logout"},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["scope_include"] == "/shop/*\n/\n/cart"  # cleaned, comments dropped
    assert out["scope_exclude"] == "/logout"
    # round-trips on a fresh GET
    assert c.get(f"/api/apps/{app_id}").json()["scope_include"] == "/shop/*\n/\n/cart"


def test_split_by_scope() -> None:
    urls = ["https://x.example/", "https://x.example/admin/a", "https://x.example/shop"]
    keep, out = split_by_scope(urls, "", "/admin")
    assert keep == ["https://x.example/", "https://x.example/shop"]
    assert out == ["https://x.example/admin/a"]


def test_headers_skip_excluded_pages_and_keep_their_issues(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    admin = bad_app.url + "/admin"
    c.patch(f"/api/apps/{app_id}", json={"key_pages": [bad_app.url + "/", admin]})
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]})
    while run_one(db):
        pass
    on_admin = [
        f
        for f in db.query(Finding).filter_by(app_id=app_id, source="headers")
        if f.location == admin
    ]
    assert on_admin, "the bad site's /admin should have header issues"
    c.patch(f"/api/apps/{app_id}", json={"scope_exclude": "/admin"})
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]})
    while run_one(db):
        pass
    last = (
        db.query(CheckResult)
        .filter_by(app_id=app_id, source="headers")
        .order_by(CheckResult.id.desc())
        .first()
    )
    assert last is not None
    assert [p["url"] for p in last.data["pages"]] == [bad_app.url + "/"]
    db.expire_all()
    # Not looked at is not fixed.
    assert all(db.get(Finding, f.id).status == "open" for f in on_admin)  # type: ignore[union-attr]


def test_outside_scope_only_knows_urls() -> None:
    outside = outside_scope("", "/admin")
    assert outside("https://x.example/admin/users#cookie=sid")
    assert not outside("https://x.example/#data-flow")
    assert not outside("GET /admin/users")  # an API operation, not a URL
    assert not outside_scope("", "")("https://x.example/admin")  # no scope set


def _seed(db: Session, app_id: int, source: str, check: str, *locations: str) -> list[int]:
    """Open issues from one run of `source`, one per location (ids in the same order)."""
    app = db.get(App, app_id)
    assert app is not None
    items = [
        FindingIn(
            check_id=check,
            category=Category.security,
            severity=Severity.medium,
            title=check,
            location=loc,
            evidence={"scan_type": "passive"},
        )
        for loc in locations
    ]
    out = record_results(db, app, source, items)
    db.commit()
    return [f.id for f in out.new]


def _run(db: Session, c: Any, app_id: int, kinds: list[str]) -> None:
    assert c.post("/api/scans", json={"app_id": app_id, "kinds": kinds}).status_code == 201
    while run_one(db):
        pass


def test_page_visit_keeps_issues_on_excluded_pages_open(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    checkout = bad_app.url + "/checkout"
    c.patch(f"/api/apps/{app_id}", json={"key_pages": [bad_app.url + "/", checkout]})
    kept, gone = _seed(
        db, app_id, "page_visit", "cookies.old", f"{checkout}#cookie=old", f"{bad_app.url}/#c=old"
    )
    c.patch(f"/api/apps/{app_id}", json={"scope_exclude": "/checkout"})
    _run(db, c, app_id, ["page_visit"])
    db.expire_all()
    assert db.get(Finding, kept).status == "open"  # type: ignore[union-attr]
    assert db.get(Finding, gone).status == "fixed"  # type: ignore[union-attr]  # looked, not seen


def test_zap_keeps_issues_on_excluded_paths_open(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    fake_zap["base"] = bad_app.url
    kept, gone = _seed(
        db, app_id, "zap", "zap.10021", f"{bad_app.url}/admin/users#zap-1", f"{bad_app.url}/a#zap-1"
    )
    c.patch(f"/api/apps/{app_id}", json={"scope_exclude": "/admin"})
    fake_zap["runs"] = [({"10038": "CSP Header Not Set"}, {})]
    _run(db, c, app_id, ["zap_baseline"])
    db.expire_all()
    assert db.get(Finding, kept).status == "open"  # type: ignore[union-attr]
    assert db.get(Finding, gone).status == "fixed"  # type: ignore[union-attr]
