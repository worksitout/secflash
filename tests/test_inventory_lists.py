"""Tests for the Inventory lists built from what scans already stored: tech stack (each row says how
we know), domains, API endpoints and third parties. Nothing here scans: empty results give empty
lists, and a value we never read says so instead of guessing.
Uses: app.services.inventory_lists, app.models, tests.helpers, tests.threat_fakes. Used by: pytest.
"""

from datetime import timedelta
from hashlib import sha256
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Finding, InventoryItem
from tests.helpers import client, setup_admin
from tests.threat_fakes import add_app


def result(db: Session, app: App, source: str, data: dict[str, Any]) -> None:
    db.add(CheckResult(app_id=app.id, scan_id=None, source=source, data=data))
    db.commit()


def finding(db: Session, app: App, check_id: str, location: str, **over: Any) -> None:
    fields: dict[str, Any] = {
        "app_id": app.id,
        "fingerprint": sha256(f"{check_id}{location}".encode()).hexdigest(),
        "source": "attack_surface",
        "check_id": check_id,
        "category": "security",
        "severity": "info",
        "title": check_id,
        "location": location,
        "status": "open",
    }
    db.add(Finding(**{**fields, **over}))
    db.commit()


def package(db: Session, app: App, name: str, version: str = "1.0.0", **over: Any) -> None:
    fields: dict[str, Any] = {
        "source_type": "app_sbom",
        "source_id": app.id,
        "ecosystem": "npm",
        "name": name,
        "version": version,
        "exposure": "shipped",
    }
    db.add(InventoryItem(**{**fields, **over}))
    db.commit()


def lists(app: App) -> dict[str, Any]:
    c: TestClient = client()
    setup_admin(c)
    r = c.get(f"/api/apps/{app.id}/inventory")
    assert r.status_code == 200
    return r.json()


def rows_by(body: dict[str, Any], tab: str, key: str) -> dict[str, dict[str, Any]]:
    return {row[key]: row for row in body[tab]}


def test_an_app_nothing_ran_on_has_empty_lists(db: Session) -> None:
    body = lists(add_app(db))
    assert body["dependencies"] == 0
    assert body["stack"] == []
    assert body["domains"] == []
    assert body["endpoints"] == []
    assert body["third_parties"] == []


def test_stack_from_packages_says_where_it_came_from(db: Session) -> None:
    app = add_app(db)
    package(db, app, "next", "14.2.20")
    package(db, app, "pg", "8.13.1")
    package(db, app, "stripe", "14.21.0")
    package(db, app, "typescript", "5.7.3", exposure="dev")
    package(db, app, "eslint", "9.0.0", exposure="dev")
    rows = rows_by(lists(app), "stack", "found")
    assert rows["Next.js 14.2.20"]["what"] == "Framework"
    assert rows["Next.js 14.2.20"]["how"] == "Package list"
    assert rows["PostgreSQL"]["what"] == "Database"
    assert rows["Stripe"]["what"] == "Payments"
    assert rows["TypeScript"]["what"] == "Language"
    assert not any("eslint" in found.lower() for found in rows)


def test_a_dev_only_framework_package_is_not_the_stack(db: Session) -> None:
    app = add_app(db)
    package(db, app, "express", exposure="dev")
    assert lists(app)["stack"] == [
        {"what": "Language", "found": "JavaScript", "how": "Package list"}
    ]


def test_stack_from_the_site_merges_with_packages(db: Session) -> None:
    app = add_app(db)
    package(db, app, "next", "14.2.20")
    result(db, app, "re_static", {"framework": "next"})
    rows = rows_by(lists(app), "stack", "found")
    assert rows["Next.js 14.2.20"]["how"] == "Package list and the site's JavaScript"
    assert "Next.js" not in rows


def test_plain_javascript_is_not_a_framework(db: Session) -> None:
    app = add_app(db)
    result(db, app, "re_static", {"framework": "plain"})
    assert lists(app)["stack"] == []


def test_stack_from_headers_firewall_certificate_and_mail(db: Session) -> None:
    app = add_app(db)
    headers = {"server": "cloudflare", "cf-ray": "abc", "x-powered-by": "Express"}
    result(db, app, "headers", {"pages": [{"url": app.url, "headers": headers}]})
    result(db, app, "waf_present", {"detected": True, "evidence": {"firewall": "Cloudflare"}})
    result(db, app, "tls", {"certificate": {"ok": True, "issuer": "Let's Encrypt"}})
    result(db, app, "email_dns", {"domain": "shop.example", "mx": ["10 aspmx.l.google.com."]})
    rows = rows_by(lists(app), "stack", "found")
    assert rows["Cloudflare"]["what"] == "CDN and firewall"
    assert rows["Cloudflare"]["how"] == "Response headers and the firewall check"
    assert rows["Express"]["what"] == "Runs on"
    assert rows["Let's Encrypt"]["what"] == "SSL certificates"
    assert rows["Google Workspace"]["what"] == "Email"
    assert rows["Google Workspace"]["how"] == "DNS records"


def test_an_unknown_mail_host_is_shown_as_it_is(db: Session) -> None:
    app = add_app(db)
    result(db, app, "email_dns", {"domain": "shop.example", "mx": ["10 mail.shop.example."]})
    assert rows_by(lists(app), "stack", "found")["mail.shop.example"]["what"] == "Email"


def test_payments_seen_on_the_page_count(db: Session) -> None:
    app = add_app(db)
    flow = {"host": "js.pay.example", "company": "Examplepay", "category": "payments"}
    result(db, app, "page_visit", {"pages": [{"url": app.url, "data_flow": [flow]}]})
    rows = rows_by(lists(app), "stack", "found")
    assert rows["Examplepay"] == {"what": "Payments", "found": "Examplepay", "how": "Page scripts"}


def surface(db: Session, app: App, *hosts: str, probed: bool = False) -> None:
    data = {"domain": "shop.example", "subdomains": list(hosts), "probed": probed}
    result(db, app, "attack_surface", data)


def test_domains_without_a_probe_never_read_as_live(db: Session) -> None:
    app = add_app(db)
    surface(db, app, "shop.example", "old.shop.example")
    row = rows_by(lists(app), "domains", "address")["old.shop.example"]
    assert row["state"] == "In certificate logs, not tested"
    assert row["how"] == "Certificate logs"
    assert row["certificate"] == ""


def test_domains_with_a_probe(db: Session) -> None:
    app = add_app(db)
    surface(db, app, "shop.example", "api.shop.example", "gone.shop.example", probed=True)
    finding(
        db,
        app,
        "surface.subdomains",
        "shop.example",
        evidence={"live": [{"host": "api.shop.example", "status": 200}]},
    )
    rows = rows_by(lists(app), "domains", "address")
    assert rows["api.shop.example"]["state"] == "Live"
    assert rows["gone.shop.example"]["state"] == "No answer"


def test_domains_show_problems_with_their_code(db: Session) -> None:
    app = add_app(db)
    surface(db, app, "shop.example", "staging.shop.example", "cdn.shop.example", probed=True)
    finding(db, app, "surface.nonprod", "staging.shop.example", fingerprint="a")
    finding(
        db,
        app,
        "surface.dangling_cname",
        "cdn.shop.example",
        evidence={"target": "gone.azurewebsites.net"},
    )
    rows = rows_by(lists(app), "domains", "address")
    assert rows["staging.shop.example"]["state"] == "Live, looks like a test host"
    assert rows["cdn.shop.example"]["state"] == "Points at a name that doesn't exist"
    assert rows["cdn.shop.example"]["points_at"] == "gone.azurewebsites.net"
    assert rows["cdn.shop.example"]["code"].startswith("SF-")


def test_a_closed_problem_no_longer_shows(db: Session) -> None:
    app = add_app(db)
    surface(db, app, "shop.example", "cdn.shop.example", probed=True)
    finding(db, app, "surface.dangling_cname", "cdn.shop.example", status="fixed")
    assert rows_by(lists(app), "domains", "address")["cdn.shop.example"]["state"] == "No answer"


def test_the_app_host_gets_certificate_and_edge(db: Session) -> None:
    app = add_app(db)
    surface(db, app, app.host)
    soon = (utcnow() + timedelta(days=61, hours=2)).isoformat()
    result(db, app, "tls", {"certificate": {"ok": True, "not_after": soon, "issuer": "X"}})
    page = {"url": app.url, "status": 200, "headers": {"cf-ray": "abc"}}
    result(db, app, "headers", {"pages": [page]})
    row = rows_by(lists(app), "domains", "address")[app.host]
    assert row["state"] == "Live"
    assert row["certificate"] == "61 days left"
    assert row["through"] == "Cloudflare"
    assert row["how"] == "This app's address"


def test_the_app_host_shows_without_attack_surface(db: Session) -> None:
    app = add_app(db)
    result(db, app, "tls", {"certificate": {"ok": False, "error": "expired"}})
    row = rows_by(lists(app), "domains", "address")[app.host]
    assert row["certificate"] == "Failed"


def test_an_app_that_redirects_says_where_to(db: Session) -> None:
    app = add_app(db)
    final = f"https://www.{app.host}/"
    result(db, app, "headers", {"pages": [{"url": app.url, "status": 200, "final_url": final}]})
    row = rows_by(lists(app), "domains", "address")[app.host]
    assert row["state"] == f"Redirects to www.{app.host}"


def test_endpoints_merge_code_and_page_calls(db: Session) -> None:
    app = add_app(db)
    result(
        db,
        app,
        "re_static",
        {
            "endpoints": [
                {"method": "GET", "url": "/api/products", "file": "main.js"},
                {"method": "POST", "url": f"{app.url}/api/checkout", "file": "main.js"},
                {"method": "GET", "url": "https://other.example/v1/x", "file": "main.js"},
            ],
            "routes": [{"path": "/admin/users", "file": "main.js"}],
        },
    )
    page = {"url": app.url, "api_calls": [f"{app.url}/api/products?token=abc", f"{app.url}/api/me"]}
    result(db, app, "page_visit", {"pages": [page]})
    finding(
        db,
        app,
        "re.hidden_routes",
        app.url,
        source="re_static",
        evidence={"routes": ["/admin/users"]},
    )
    rows = rows_by(lists(app), "endpoints", "path")
    assert set(rows) == {"/api/products", "/api/checkout", "/admin/users", "/api/me"}
    assert rows["/api/products"]["method"] == "GET"
    assert rows["/api/products"]["found_in"] == "JavaScript and the page visit"
    assert rows["/api/products"]["access"] == "Called while logged out"
    assert rows["/api/checkout"]["method"] == "POST"
    assert rows["/api/checkout"]["found_in"] == "JavaScript"
    assert rows["/api/checkout"]["access"] == "Not tested"
    assert rows["/api/me"]["method"] == "Any"
    assert rows["/api/me"]["found_in"] == "Page visit"
    assert rows["/admin/users"]["method"] == "Route"
    assert rows["/admin/users"]["access"] == "Private-looking, public in the code"


def test_a_broken_address_in_a_script_is_left_out(db: Session) -> None:
    app = add_app(db)
    urls = ["http://[not-an-address", "/api/fine"]
    result(db, app, "re_static", {"endpoints": [{"method": "GET", "url": u} for u in urls]})
    assert set(rows_by(lists(app), "endpoints", "path")) == {"/api/fine"}


def test_an_issue_marked_as_expected_still_describes_the_host(db: Session) -> None:
    app = add_app(db)
    surface(db, app, "shop.example", "cdn.shop.example", probed=True)
    finding(db, app, "surface.dangling_cname", "cdn.shop.example", status="expected")
    row = rows_by(lists(app), "domains", "address")["cdn.shop.example"]
    assert row["state"] == "Points at a name that doesn't exist"


def test_public_api_docs_are_an_endpoint(db: Session) -> None:
    app = add_app(db)
    finding(
        db,
        app,
        "re.openapi_public",
        f"{app.url}/openapi.json",
        source="re_probe",
        evidence={"path": "/openapi.json", "operations": 12},
    )
    row = rows_by(lists(app), "endpoints", "path")["/openapi.json"]
    assert row["found_in"] == "Public API file"
    assert row["access"] == "Public"


def test_third_parties_merge_across_pages(db: Session) -> None:
    app = add_app(db)
    beacon = {
        "host": "js.metrics.example",
        "owner": "Metrics",
        "company": "Metrics Inc",
        "category": "analytics",
        "country": "US",
        "in_eu": False,
        "requests": 3,
    }
    pay = {
        "host": "js.pay.example",
        "owner": "",
        "company": "",
        "category": "",
        "country": "DE",
        "in_eu": True,
        "requests": 1,
    }
    cookie = {"name": "_m", "domain": ".metrics.example", "third_party": True, "owner": "Metrics"}
    pages = [
        {"url": f"{app.url}/", "data_flow": [beacon, pay], "cookies": [cookie]},
        {"url": f"{app.url}/about", "data_flow": [beacon], "cookies": []},
    ]
    result(db, app, "page_visit", {"pages": pages})
    rows = rows_by(lists(app), "third_parties", "service")
    assert rows["Metrics Inc"]["what"] == "Analytics"
    assert rows["Metrics Inc"]["where"] == "Every page"
    assert (
        rows["Metrics Inc"]["note"] == "United States, outside the EU. Sets cookies before consent"
    )
    assert rows["Metrics Inc"]["how"] == "Page visit: 6 requests"
    assert rows["js.pay.example"]["what"] == "Not known"
    assert rows["js.pay.example"]["where"] == "1 of 2 pages"
    assert rows["js.pay.example"]["note"] == "Germany"
    assert rows["js.pay.example"]["how"] == "Page visit: 1 request"


def test_a_new_script_is_noted(db: Session) -> None:
    app = add_app(db)
    flow = {"host": "cdn.chat.example", "company": "Chat", "category": "customer-success"}
    result(db, app, "page_visit", {"pages": [{"url": app.url, "data_flow": [flow]}]})
    finding(
        db,
        app,
        "scripts.new_third_party",
        f"{app.url}/#script-host=cdn.chat.example",
        source="page_visit",
    )
    row = rows_by(lists(app), "third_parties", "service")["Chat"]
    assert row["what"] == "Customer support"
    assert row["note"] == "New script"


def test_results_of_another_app_stay_out(db: Session) -> None:
    app = add_app(db, "one")
    other = add_app(db, "two")
    result(db, other, "re_static", {"framework": "next"})
    package(db, other, "next", "14.0.0")
    assert lists(app)["stack"] == []
