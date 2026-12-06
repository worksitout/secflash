"""Tests for Find your apps: what each provider lists from its account through a fake API (Vercel
production domains, Cloudflare zones and Pages projects, DigitalOcean App Platform apps and
Droplets, Supabase projects, Hetzner servers), the "isn't an app in SecFlash" finding, the list
in the Cloud API and over MCP, and the import: admins only, only an address the account lists,
through the same checks as Add app (the SSRF guard, the plan limit, duplicates), and never a
scan.

Uses: worker.jobs.cloud (found, the providers), app.routes.cloud, app.services.limits, respx,
tests.test_cloud_providers, tests.mcp_helpers. Used by: pytest.
"""

from typing import Any

import httpx
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CloudCheck, Job, Server
from app.services import limits
from app.services.limits import Limits
from app.services.settings import set_setting
from core.codes import resolve
from core.findings import Severity
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _rpc, _token
from tests.test_cloud_providers import (
    CF,
    DO,
    GOOD,
    SB,
    TOKEN,
    _cf_api,
    _check,
    _do_api,
    _do_exposure,
    _droplet,
    _hetzner_api,
    _sb_settings,
    _server,
    _vc_api,
)
from worker.jobs.cloud import cloudflare, digitalocean, found, hetzner, supabase, vercel

SHOP = {"kind": "app", "name": "shop", "address": "https://shop.example"}


def test_only_a_plain_public_name_counts_as_an_app_address() -> None:
    assert found.host_of("https://Shop.Example/path") == "shop.example"
    assert found.host_of("shop.example.") == "shop.example"
    for bad in ("*.shop.example", "203.0.113.5", "localhost", "", None, "http://[::1]/"):
        assert found.host_of(bad) == "", bad
    assert found.app("shop", "shop.example") == SHOP
    assert found.app("x", "*.shop.example") is None
    assert found.server("box", None) is None


def test_the_list_keeps_each_address_once_and_www_counts_as_the_same_host() -> None:
    twice = [SHOP, None, {**SHOP, "name": "again"}, found.server("box", "203.0.113.5")]
    assert [e["address"] for e in found.listed(twice)] == ["https://shop.example", "203.0.113.5"]
    assert found.covered("www.shop.example", {"shop.example"})
    assert found.covered("shop.example", {"www.shop.example"})
    assert not found.covered("api.shop.example", {"shop.example"})


def _addresses(data: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(e["kind"], e["name"], e["address"]) for e in data["found"]]


@respx.mock
def test_vercel_lists_production_domains_and_falls_back_to_vercel_app() -> None:
    own = {"alias": ["shop.example", "www.shop.example", "shop-acme.vercel.app"]}
    projects = [
        {"id": "p1", "name": "shop", "targets": {"production": own}},
        {"id": "p2", "name": "docs", "targets": {"production": {"alias": ["docs-x.vercel.app"]}}},
        {"id": "p3", "name": "never-deployed"},
    ]
    _vc_api(projects)
    assert _addresses(vercel.check(TOKEN)[1]) == [
        ("app", "docs", "https://docs-x.vercel.app"),
        ("app", "shop", "https://shop.example"),
        ("app", "shop", "https://www.shop.example"),
    ]


def _pages(status: int, projects: list[dict[str, Any]]) -> None:
    _cf_api(GOOD, [])
    account = f"{CF}/accounts/acc1"
    respx.get(f"{CF}/accounts").mock(
        return_value=httpx.Response(200, json={"result": [{"id": "acc1"}]})
    )
    for unused in ("r2/buckets", "members", "tokens"):
        respx.get(f"{account}/{unused}").mock(return_value=httpx.Response(200, json={"result": []}))
    respx.get(f"{account}/pages/projects").mock(
        return_value=httpx.Response(status, json={"result": projects})
    )


@respx.mock
def test_cloudflare_lists_zones_and_pages_projects() -> None:
    projects = [
        {"name": "blog", "subdomain": "blog.pages.dev", "domains": ["blog.pages.dev"]},
        {"name": "site", "subdomain": "site.pages.dev", "domains": ["site.pages.dev", "x.example"]},
    ]
    _pages(200, projects)
    assert _addresses(cloudflare.check(TOKEN)[1]) == [
        ("app", "blog", "https://blog.pages.dev"),
        ("app", "example.com", "https://example.com"),
        ("app", "site", "https://x.example"),
    ]


@respx.mock
def test_a_cloudflare_token_without_pages_still_lists_its_zones() -> None:
    _pages(403, [])
    _, data = cloudflare.check(TOKEN)
    assert _addresses(data) == [("app", "example.com", "https://example.com")]
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Pages projects", "Cloudflare Pages: Read")
    ]


@respx.mock
def test_digitalocean_lists_app_platform_apps_and_droplets_as_servers() -> None:
    _do_api([_droplet(1, "web")], [])
    apps = [
        {"spec": {"name": "api", "domains": [{"domain": "api.shop.example"}]}, "live_url": "x"},
        {"spec": {"name": "jobs"}, "live_url": "https://jobs-abc12.ondigitalocean.app"},
    ]
    _do_exposure(apps=apps)
    assert _addresses(digitalocean.check(TOKEN)[1]) == [
        ("app", "api", "https://api.shop.example"),
        ("app", "jobs", "https://jobs-abc12.ondigitalocean.app"),
        ("server", "web", "2.3.4.5"),
    ]
    respx.get(f"{DO}/apps").mock(return_value=httpx.Response(403, json={}))
    _, data = digitalocean.check(TOKEN)
    assert _addresses(data) == [("server", "web", "2.3.4.5")]
    assert ("App Platform apps", "app:read") in [(p["check"], p["needs"]) for p in data["skipped"]]


def _supabase_api() -> None:
    _sb_settings()
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )


@respx.mock
def test_supabase_builds_each_projects_address_and_hetzner_lists_only_servers() -> None:
    _supabase_api()
    assert _addresses(supabase.check(TOKEN)[1]) == [("app", "shop", "https://abc.supabase.co")]
    _hetzner_api([_server("box", [9])], [{"id": 9, "name": "web", "rules": []}])
    assert _addresses(hetzner.check(TOKEN)[1]) == [("server", "box", "2.3.4.5")]


def _add_app(db: Session, host: str) -> App:
    c = client()
    setup_admin(c)
    r = c.post("/api/apps", json={"url": f"https://{host}"})
    assert r.status_code == 201, r.text
    app = db.get(App, r.json()["id"])
    assert app is not None
    return app


@respx.mock
def test_an_address_no_app_covers_is_an_info_finding_and_a_covered_one_isnt(db: Session) -> None:
    _add_app(db, "www.shop.example")
    set_setting(db, "vercel_token", TOKEN)
    aliases = {"alias": ["shop.example", "admin.shop.example"]}
    project = {"id": "p1", "name": "shop", "ssoProtection": {"x": 1}}
    _vc_api([{**project, "targets": {"production": aliases}}])
    row = _check(db, "vercel")
    assert row is not None and row.status == "done"
    (f,) = row.findings
    assert f["check_id"] == "cloud.found.not_in_secflash.vercel.admin.shop.example"
    assert f["severity"] == "info" and f["location"] == "vercel:shop"
    assert f["title"] == "admin.shop.example isn't an app in SecFlash"
    code = resolve(f["check_id"], "security")
    assert (code.code, code.subgroup) == ("SF-CLD-701", 700)


@respx.mock
def test_servers_in_an_account_are_listed_but_never_flagged(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    server = {**_server("box", [9]), "protection": {"delete": True}}
    _hetzner_api([server], [{"id": 9, "name": "web", "rules": []}])
    row = _check(db)
    assert row is not None and row.findings == [] and row.data["found"]


def _listed(db: Session, provider: str, *entries: dict[str, str]) -> None:
    """A finished check that found these entries, with the finding a real check would write."""
    set_setting(db, f"{provider}_token", TOKEN)
    findings = found.not_in_secflash(provider, entries, set())
    row = CloudCheck(
        provider=provider,
        status="done",
        data={"found": list(entries), "watch": {"k": {"value": "v"}}},
        findings=[f.model_dump(mode="json") for f in findings],
    )
    db.add(row)
    db.commit()


def _vercel_row(c: TestClient) -> dict[str, Any]:
    return next(r for r in c.get("/api/cloud").json() if r["provider"] == "vercel")


def test_the_cloud_api_lists_what_was_found_and_whether_its_added(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.post("/api/apps", json={"url": "https://shop.example"}).status_code == 201
    db.add(Server(name="box", host="box.example"))
    api = {"kind": "app", "name": "api", "address": "https://api.shop.example"}
    by_name = {"kind": "server", "name": "box", "address": "203.0.113.5"}
    other = {"kind": "server", "name": "db", "address": "203.0.113.6"}
    _listed(db, "vercel", SHOP, api, by_name, other)
    row = _vercel_row(c)
    assert [(e["address"], e["added"]) for e in row["found"]] == [
        ("https://shop.example", True),
        ("https://api.shop.example", False),
        ("203.0.113.5", True),
        ("203.0.113.6", False),
    ]
    assert "found" not in row["data"] and "watch" not in row["data"]
    # The finding for the app that exists is already gone, without a new check.
    assert [f["title"] for f in row["findings"]] == ["api.shop.example isn't an app in SecFlash"]
    assert row["findings"][0]["code"] == "SF-CLD-701"


def test_a_disconnected_provider_lists_nothing(db: Session) -> None:
    c = client()
    setup_admin(c)
    _listed(db, "vercel", SHOP)
    set_setting(db, "vercel_token", "")
    db.commit()
    assert _vercel_row(c)["found"] == []
    pick = {"provider": "vercel", "address": SHOP["address"]}
    (out,) = c.post("/api/cloud/import", json={"items": [pick]}).json()
    assert out["app_id"] is None and "newest check" in out["error"]


def _import(c: TestClient, *addresses: str, **more: Any) -> Any:
    items = [{"provider": "vercel", "address": a} for a in addresses]
    return c.post("/api/cloud/import", json={"items": items, **more})


def test_only_an_admin_can_import_and_nothing_is_added_until_then(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    _listed(db, "vercel", SHOP)
    assert db.scalar(select(App)) is None  # listing adds nothing
    assert _import(member, SHOP["address"]).status_code == 403
    assert db.scalar(select(App)) is None


def test_importing_adds_a_normal_app_and_starts_no_scan(db: Session) -> None:
    c = client()
    setup_admin(c)
    _listed(db, "vercel", SHOP)
    r = _import(c, SHOP["address"])
    assert r.status_code == 200, r.text
    (out,) = r.json()
    assert out["error"] == "" and out["address"] == "https://shop.example"
    app = db.get(App, out["app_id"])
    assert app is not None
    assert (app.name, app.url, app.host) == ("shop", "https://shop.example", "shop.example")
    assert (app.status, app.added_via) == ("active", "dashboard")
    assert [p.url for p in app.pages] == ["https://shop.example/"]
    assert db.scalars(select(Job)).all() == []  # no scan, and never an attack check
    row = _vercel_row(c)
    assert row["found"][0]["added"] is True and row["findings"] == []
    (again,) = _import(c, SHOP["address"]).json()
    assert again["app_id"] is None and again["error"] == "this app is already added"


def test_only_an_address_the_account_lists_can_be_imported(db: Session) -> None:
    c = client()
    setup_admin(c)
    box = {"kind": "server", "name": "box", "address": "203.0.113.5"}
    _listed(db, "vercel", SHOP, box)
    out = _import(c, "https://evil.example", "203.0.113.5", SHOP["address"]).json()
    assert [bool(o["app_id"]) for o in out] == [False, False, True]
    assert "newest check" in out[0]["error"] and "newest check" in out[1]["error"]
    unknown = [{"provider": "nope", "address": SHOP["address"]}]
    (refused,) = c.post("/api/cloud/import", json={"items": unknown}).json()
    assert refused["app_id"] is None
    assert c.post("/api/cloud/import", json={"items": []}).status_code == 422


def test_an_imported_address_goes_through_the_ssrf_guard(db: Session) -> None:
    c = client()
    setup_admin(c)
    inside = {"kind": "app", "name": "meta", "address": "https://metadata.internal"}
    odd_port = {"kind": "app", "name": "odd", "address": "ftp://files.example"}
    _listed(db, "vercel", inside, odd_port)
    for out in _import(c, inside["address"], odd_port["address"]).json():
        assert out["app_id"] is None and out["error"].startswith("can't add this app")
    assert db.scalar(select(App)) is None


def test_the_plan_limit_stops_an_import_partway(db: Session) -> None:
    c = client()
    setup_admin(c)
    docs = {"kind": "app", "name": "docs", "address": "https://docs.example"}
    _listed(db, "vercel", SHOP, docs)
    limits.put(db, Limits(apps=1))
    db.commit()
    first, second = _import(c, SHOP["address"], docs["address"]).json()
    assert first["app_id"] and second["app_id"] is None
    assert second["error"] == "This plan allows 1 app."
    assert db.query(App).count() == 1


def test_an_import_can_name_the_project(db: Session) -> None:
    c = client()
    setup_admin(c)
    _listed(db, "vercel", SHOP)
    project = c.post("/api/projects", json={"name": "Store"}).json()
    (out,) = _import(c, SHOP["address"], project_id=project["id"]).json()
    app = db.get(App, out["app_id"])
    assert app is not None and app.project_id == project["id"]


def test_a_not_in_secflash_finding_can_be_marked_as_expected(db: Session) -> None:
    c = client()
    setup_admin(c)
    _listed(db, "vercel", SHOP)
    (f,) = _vercel_row(c)["findings"]
    mark = {"scope": "cloud:vercel", "check_id": f["check_id"], "location": f["location"]}
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200
    row = _vercel_row(c)
    assert row["findings"] == [] and [e["code"] for e in row["expected"]] == ["SF-CLD-701"]


def test_mcp_can_read_the_list_and_has_no_way_to_import(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    _listed(db, "vercel", SHOP)
    ok, out = _call(mcp_http, token, "get_servers")
    assert ok
    (vercel_row,) = [r for r in out["cloud"]["untrusted_content"] if r["provider"] == "vercel"]
    assert vercel_row["found"] == [{**SHOP, "added": False}]
    tools = _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    assert not [t["name"] for t in tools if "import" in t["name"]]
    assert db.scalar(select(App)) is None


def test_the_finding_severity_and_words() -> None:
    (f,) = found.not_in_secflash("vercel", [SHOP], {"other.example"})
    assert f.severity == Severity.info and "Find your apps" in f.fix
    assert f.evidence == {"address": "https://shop.example"}
