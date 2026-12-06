"""Tests for Inventory's Routes and AI tabs over the API: route coverage from a stored code scan
(Noir's report on the sample app) against stored live results, the tab counts in the short
lists, the AI list with items new since the code scan before, and who may read them. The pure
parts of the coverage (path keys, parts, reasons) are tested without a database at the end.
Uses: app.services (inventory_routes, inventory_ai), worker.jobs (code_noir, code_openapi),
tests.helpers, tests.threat_fakes. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding
from app.services import inventory_routes as ir
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app
from worker.jobs import code_noir, code_openapi

FIXTURES = Path(__file__).parent / "fixtures" / "route_map"


def route_map() -> dict[str, Any]:
    report = json.loads((FIXTURES / "noir.json").read_text(encoding="utf-8"))
    return {
        **code_noir.parse(report, "app"),
        "openapi": code_openapi.read(FIXTURES / "app", [], []),
    }


def admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def store(db: Session, app_id: int, source: str, data: dict[str, Any]) -> None:
    db.add(CheckResult(app_id=app_id, source=source, data=data))
    db.commit()


def live(db: Session, app_id: int) -> None:
    host = "https://shop.example"
    store(
        db,
        app_id,
        "page_visit",
        {
            "pages": [
                {"url": f"{host}/v1/products", "status": 200,
                 "api_calls": [f"{host}/v1/cart/items", "https://other.example/v1/admin/users"]},
                {"url": f"{host}/v1/products/42", "status": 200, "api_calls": []},
                {"url": f"{host}/v1/coupons/SAVE10", "status": 404, "api_calls": []},
            ]
        },
    )  # fmt: skip
    store(db, app_id, "headers", {"pages": [{"url": f"{host}/health", "status": 200}]})
    db.add(
        Finding(
            app_id=app_id,
            fingerprint="zap-orders",
            source="zap_baseline",
            check_id="zap.10038",
            category="security",
            severity="low",
            title="CSP header not set",
            location=f"{host}/v1/orders/7",
        )
    )
    db.commit()


def test_routes_tab_compares_code_reach_and_the_openapi_file(db: Session) -> None:
    app = add_app(db, linked=True)
    store(
        db,
        app.id,
        "code_scan",
        {"repo": "acme/shop", "commit": "4f2c91a0b1", "route_map": route_map()},
    )
    live(db, app.id)
    body = admin().get(f"/api/apps/{app.id}/inventory/routes").json()
    assert body["read"] is True
    assert body["commit"] == "4f2c91a"
    assert body["routes"] == 11
    assert body["reached"] == 5  # health, products x2, cart items (called), orders (an issue)
    assert body["openapi"] == "openapi.json"
    assert body["only_in_openapi"] == 1
    assert body["not_in_openapi"] == 5
    rows = {(r["method"], r["path"]): r for r in body["rows"]}
    assert rows[("GET", "/v1/orders/:orderId")]["state"] == "reached"
    assert rows[("GET", "/v1/coupons/{code}")]["state"] == "answered_404"
    admin_users = rows[("GET", "/v1/admin/users")]
    assert admin_users["state"] == "not_reached"
    assert admin_users["reason"] == "Needs a login"
    assert rows[("DELETE", "/v1/cart/items/:itemId")]["reason"] == "Changes data"
    assert rows[("GET", "/v2/products/search")]["openapi"] == "only"
    assert rows[("GET", "/v2/products/search")]["in_code"] is False
    assert rows[("POST", "/v1/orders/:orderId/refund")]["params"] == [
        {"where": "path", "names": "orderId"},
        {"where": "body", "names": "reason"},
    ]
    keys = [r["key"] for r in body["reasons"]]
    assert keys == ["answered_404", "login", "changes"]
    assert body["needs_login"] is True  # this app has no test login
    parts = {p["part"]: p for p in body["parts"]}
    assert parts["/v1/products"] == {"part": "/v1/products", "reached": 2, "total": 2}


def test_a_get_only_visit_does_not_reach_a_route_that_changes_data(db: Session) -> None:
    app = add_app(db, linked=True)
    store(db, app.id, "code_scan", {"route_map": route_map()})
    store(db, app.id, "headers", {"pages": [{"url": "https://shop.example/v1/cart/items"}]})
    rows = {(r["method"], r["path"]): r for r in ir.build(db, app)["rows"]}
    assert rows[("POST", "/v1/cart/items")]["state"] == "not_reached"


def test_no_route_map_yet_is_an_empty_tab_and_the_lists_count_zero(db: Session) -> None:
    app = add_app(db, linked=True)
    store(db, app.id, "code_scan", {"repo": "acme/shop", "routes": {"endpoints": []}})
    c = admin()
    body = c.get(f"/api/apps/{app.id}/inventory/routes").json()
    assert body["read"] is False
    assert body["rows"] == []
    lists = c.get(f"/api/apps/{app.id}/inventory").json()
    assert lists["routes"] == 0
    assert lists["ai"] == 0


def test_the_short_lists_count_routes_and_ai(db: Session) -> None:
    app = add_app(db, linked=True)
    ai = {"sdks": [{"label": "Vercel AI SDK"}], "models": [{"name": "gpt-4.1-mini"}],
          "frameworks": [], "tools": [{"name": "fetchUrl", "file": "a.ts"}], "mcp": []}  # fmt: skip
    store(db, app.id, "code_scan", {"route_map": route_map(), "ai": ai})
    lists = admin().get(f"/api/apps/{app.id}/inventory").json()
    assert lists["routes"] == 12  # 11 in the code, 1 only in openapi.json
    assert lists["ai"] == 3


def ai_list(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "sdks": [{"label": "Vercel AI SDK", "maker": "Vercel", "package": "ai", "version": "4.3.16",
                  "files": 6, "file": "src/a.ts", "agents": []}],
        "models": [{"name": "gpt-4.1-mini", "maker": "OpenAI", "use": "chat", "file": "src/a.ts",
                    "line": 3, "env": False}],
        "frameworks": [],
        "tools": [],
        "mcp": [{"name": "stripe", "package": "@stripe/mcp", "version": "latest",
                 "file": ".mcp.json"}],
        "files_read": 10,
        "capped": False,
    }  # fmt: skip
    return {**base, **over}


def test_ai_tab_marks_what_is_new_since_the_code_scan_before(db: Session) -> None:
    app = add_app(db, linked=True)
    store(db, app.id, "code_scan", {"ai": ai_list()})
    newer = ai_list(
        tools=[{"name": "fetchUrl", "what": "Fetches any address", "tags": ["Reaches the internet"],
                "file": "src/tools.ts", "line": 103}],
        models=[*ai_list()["models"], {"name": "claude-haiku-4-5", "maker": "Anthropic",
                                       "use": "chat", "file": "src/b.ts", "line": 9, "env": False}],
    )  # fmt: skip
    store(db, app.id, "code_scan", {"repo": "acme/shop", "commit": "9e1b7d2aa", "ai": newer})
    body = admin().get(f"/api/apps/{app.id}/inventory/ai").json()
    assert body["read"] is True
    assert body["compared"] is True
    assert body["new"] == 2
    assert [m["new"] for m in body["models"]] == [False, True]
    assert body["tools"][0]["new"] is True
    assert body["sdks"][0]["new"] is False


def test_the_first_ai_list_marks_nothing_new(db: Session) -> None:
    app = add_app(db, linked=True)
    store(db, app.id, "code_scan", {"ai": ai_list()})
    body = admin().get(f"/api/apps/{app.id}/inventory/ai").json()
    assert body["compared"] is False
    assert body["new"] == 0


def test_members_may_read_both_tabs(db: Session) -> None:
    app = add_app(db, linked=True)
    store(db, app.id, "code_scan", {"route_map": route_map(), "ai": ai_list()})
    member, _ = invite_user(admin())
    assert member.get(f"/api/apps/{app.id}/inventory/routes").status_code == 200
    assert member.get(f"/api/apps/{app.id}/inventory/ai").status_code == 200
    assert client().get(f"/api/apps/{app.id}/inventory/ai").status_code == 401


# --- pure parts -----------------------------------------------------------------------------------


def test_path_keys_match_every_framework_spelling() -> None:
    assert ir.key("/users/:id") == ir.key("/users/{id}") == ir.key("/users/<int:id>")
    assert ir.key("/blog/[slug]") == "/blog/{}"
    assert ir.key("/files/*path") == "/files/{}"
    assert ir.key("/a/") == "/a"
    assert ir.pattern("/users/:id/orders").match("/users/42/orders")
    assert not ir.pattern("/users/:id").match("/users/42/orders")


def test_parts_of_the_app() -> None:
    assert ir.part_of("/v1/orders/:id") == "/v1/orders"
    assert ir.part_of("/api/users") == "/api/users"
    assert ir.part_of("/internal/jobs/reindex") == "/internal"
    assert ir.part_of("/") == "/"
    assert ir.part_of("/v1/:tenant/x") == "/v1"


def test_without_a_live_scan_nothing_is_called_unreached() -> None:
    cov = ir.coverage(route_map(), ir.Reach())
    assert cov["scanned"] is False
    assert cov["reached"] == 0
    assert cov["not_reached"] == 0
    assert cov["reasons"] == []


def test_skip_list_and_not_linked_reasons() -> None:
    rm = {"routes": [
        {"method": "GET", "path": "/account/logout", "params": [], "file": "a.js", "line": 1},
        {"method": "GET", "path": "/internal/stats", "params": [], "file": "a.js", "line": 2},
    ]}  # fmt: skip
    cov = ir.coverage(rm, ir.Reach(scanned=True), has_login=True)
    reasons = {r["key"]: r for r in cov["reasons"]}
    assert reasons["skip_list"]["count"] == 1
    assert reasons["not_linked"]["line"].startswith("/internal/stats.")
    assert cov["needs_login"] is False


def test_count_without_reach() -> None:
    assert ir.count({"route_map": route_map()}) == 12
    assert ir.count({}) == 0
    assert ir.count(None) == 0
