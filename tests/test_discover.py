"""Discover endpoint: reads the fake site's robots.txt + sitemap through the SSRF guard and
returns the paths, for the scope picker.

Uses: the API client, the fake test site. Used by: `pytest`.
"""

from sqlalchemy.orm import Session

from app.services.discover import _same_host
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite


def test_same_host_rejects_other_hosts_and_junk() -> None:
    assert _same_host("https://shop.example/x", "shop.example")
    assert _same_host("http://shop.example:8080/x", "shop.example")  # port ignored
    assert _same_host("https://SHOP.example/x", "shop.example")  # host case-insensitive
    assert not _same_host("https://other.example/x", "shop.example")
    assert not _same_host("https://evil.shop.example/x", "shop.example")  # subdomain is not same
    assert not _same_host("//shop.example/x", "shop.example")  # protocol-relative, no scheme
    assert not _same_host("ftp://shop.example/x", "shop.example")
    assert not _same_host("notaurl", "shop.example")


def test_discover_returns_sitemap_paths(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    r = c.post(f"/api/apps/{app_id}/discover")
    assert r.status_code == 200, r.text
    paths = r.json()["paths"]
    # the fake sitemap lists /, /shop, /shop/item, /admin (all on the app's host)
    assert "/" in paths
    assert "/shop" in paths
    assert "/shop/item" in paths
    assert "/admin" in paths
    # the off-host <loc> (http://other.example/secret) must be filtered out
    assert "/secret" not in paths


def test_discover_adds_home_page_links(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    pages = {p["path"]: p["source"] for p in c.post(f"/api/apps/{app_id}/discover").json()["pages"]}
    # linked from the home page only (relative link resolved, query string dropped)
    assert pages["/about"] == "links"
    assert pages["/blog"] == "links"
    # in both: the sitemap wins
    assert pages["/shop"] == "sitemap"
    # assets, off-host links and fragments are not pages
    assert "/static/app.js" not in pages
    assert "/away" not in pages
