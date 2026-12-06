"""Tests for the Inventory answers: an app's dependencies merged from its repo and its pages, with
licences and direct or indirect read from the stored SBOM, threats, the newest version, search,
filters with real counts and paging; a server's packages; who may read them.
Uses: app.services (inventory, inventory_sbom), tests.helpers, tests.threat_fakes. Used by: pytest.
"""

import gzip
import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import AppSbom, InventoryItem, PackageLatest, Server, ThreatMatch
from app.services import inventory_sbom, schedules
from app.services.mcp_permissions import READ_TOOLS
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.threat_fakes import add_app, add_threat

ROOT = "11111111-0000-4000-8000-000000000001"
LOCK = "22222222-0000-4000-8000-000000000002"


def comp(name: str, version: str, licence: str = "", kind: str = "library") -> dict[str, Any]:
    purl = f"pkg:npm/{name}@{version}"
    out: dict[str, Any] = {
        "bom-ref": purl,
        "type": kind,
        "name": name,
        "version": version,
        "purl": purl,
    }
    if licence:
        out["licenses"] = [{"license": {"name": licence}}]
    return out


SBOM: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "metadata": {"component": {"bom-ref": ROOT, "type": "application", "name": "acme/shop"}},
    "components": [
        {"bom-ref": LOCK, "type": "application", "name": "package-lock.json"},
        comp("next", "14.0.0", "MIT"),
        comp("lodash", "4.17.20", "MIT"),
        comp("left-pad", "1.0.0", "WTFPL"),
    ],
    "dependencies": [
        {"ref": ROOT, "dependsOn": [LOCK]},
        {"ref": LOCK, "dependsOn": ["pkg:npm/next@14.0.0", "pkg:npm/left-pad@1.0.0"]},
        {"ref": "pkg:npm/next@14.0.0", "dependsOn": ["pkg:npm/lodash@4.17.20"]},
    ],
}


def store_sbom(db: Session, app_id: int, doc: dict[str, Any] = SBOM) -> None:
    row = db.get(AppSbom, app_id) or AppSbom(app_id=app_id, repo="acme/shop")
    row.repo = "acme/shop"
    row.created_at = utcnow()
    row.data = gzip.compress(json.dumps(doc).encode())
    db.add(row)
    db.commit()


def item(db: Session, source_id: int, name: str, version: str, **over: Any) -> None:
    fields: dict[str, Any] = {
        "source_type": "app_sbom",
        "source_id": source_id,
        "ecosystem": "npm",
        "name": name,
        "version": version,
        "purl": f"pkg:npm/{name}@{version}",
        "exposure": "shipped",
    }
    db.add(InventoryItem(**{**fields, **over}))
    db.commit()


def match(db: Session, threat_id: int, source_id: int, **over: Any) -> None:
    fields: dict[str, Any] = {
        "threat_id": threat_id,
        "source_type": "app_sbom",
        "source_id": source_id,
        "ecosystem": "npm",
        "name": "lodash",
        "version": "4.17.20",
        "exposure": "shipped",
        "state": "affects",
        "fixed_version": "4.17.21",
    }
    db.add(ThreatMatch(**{**fields, **over}))
    db.commit()


def shop(db: Session) -> int:
    app = add_app(db, linked=True)
    store_sbom(db, app.id)
    item(db, app.id, "next", "14.0.0")
    item(db, app.id, "lodash", "4.17.20")
    item(db, app.id, "left-pad", "1.0.0", exposure="dev")
    return app.id


def admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def by_name(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["name"]: r for r in body["items"]}


def test_licence_and_direct_come_from_the_sbom(db: Session) -> None:
    app_id = shop(db)
    body = admin().get(f"/api/apps/{app_id}/inventory/dependencies").json()
    rows = by_name(body)
    assert rows["next"]["licence"] == "MIT"
    assert rows["next"]["direct"] is True
    assert rows["lodash"]["direct"] is False
    assert rows["left-pad"]["licence"] == "WTFPL"
    assert rows["left-pad"]["exposure"] == "dev"
    assert body["code_scanned"] is True


def test_a_flat_lockfile_says_nothing_about_direct() -> None:
    doc: dict[str, Any] = {
        "metadata": {"component": {"bom-ref": ROOT, "type": "application"}},
        "components": [
            {"bom-ref": LOCK, "type": "application", "name": "requirements.txt"},
            comp("a", "1.0.0"),
            comp("b", "1.0.0"),
        ],
        "dependencies": [
            {"ref": ROOT, "dependsOn": [LOCK]},
            {"ref": LOCK, "dependsOn": ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]},
        ],
    }
    assert inventory_sbom.facts(doc)["pkg:npm/a@1.0.0"].direct is None


def test_a_root_package_is_walked_through() -> None:
    """A lockfile with a root package: lock > root > direct > indirect (trivy 0.75's graph)."""
    doc: dict[str, Any] = {
        "metadata": {"component": {"bom-ref": ROOT, "type": "application"}},
        "components": [
            {"bom-ref": LOCK, "type": "application", "name": "package-lock.json"},
            comp("my-app", "1.0.0"),
            comp("direct", "1.0.0"),
            comp("indirect", "1.0.0"),
        ],
        "dependencies": [
            {"ref": ROOT, "dependsOn": [LOCK]},
            {"ref": LOCK, "dependsOn": ["pkg:npm/my-app@1.0.0"]},
            {"ref": "pkg:npm/my-app@1.0.0", "dependsOn": ["pkg:npm/direct@1.0.0"]},
            {"ref": "pkg:npm/direct@1.0.0", "dependsOn": ["pkg:npm/indirect@1.0.0"]},
        ],
    }
    found = inventory_sbom.facts(doc)
    assert found["pkg:npm/direct@1.0.0"].direct is True
    assert found["pkg:npm/indirect@1.0.0"].direct is False
    assert found["pkg:npm/my-app@1.0.0"].direct is None


def test_direct_in_any_lockfile_wins_and_cycles_end() -> None:
    other = "33333333-0000-4000-8000-000000000003"
    doc: dict[str, Any] = {
        "metadata": {"component": {"bom-ref": ROOT, "type": "application"}},
        "components": [
            {"bom-ref": LOCK, "type": "application"},
            {"bom-ref": other, "type": "application"},
            comp("a", "1.0.0"),
            comp("b", "1.0.0"),
        ],
        "dependencies": [
            {"ref": ROOT, "dependsOn": [LOCK, other]},
            {"ref": LOCK, "dependsOn": ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]},
            {"ref": other, "dependsOn": ["pkg:npm/a@1.0.0"]},
            {"ref": "pkg:npm/a@1.0.0", "dependsOn": ["pkg:npm/b@1.0.0"]},
            {"ref": "pkg:npm/b@1.0.0", "dependsOn": ["pkg:npm/a@1.0.0"]},
        ],
    }
    found = inventory_sbom.facts(doc)
    assert found["pkg:npm/a@1.0.0"].direct is True
    assert found["pkg:npm/b@1.0.0"].direct is True


def test_licence_expressions_and_ids_are_read() -> None:
    doc = {
        "components": [
            {"purl": "pkg:npm/a@1", "licenses": [{"expression": "MIT OR Apache-2.0"}]},
            {"purl": "pkg:npm/b@1", "licenses": [{"license": {"id": "BSD-3-Clause"}}]},
            {"purl": "pkg:npm/c@1"},
            "junk",
        ]
    }
    found = inventory_sbom.facts(doc)
    assert found["pkg:npm/a@1"].licence == "MIT OR Apache-2.0"
    assert found["pkg:npm/b@1"].licence == "BSD-3-Clause"
    assert found["pkg:npm/c@1"].licence == ""


def test_an_unreadable_sbom_leaves_the_list_working(db: Session) -> None:
    app = add_app(db, linked=True)
    row = db.get(AppSbom, app.id)
    assert row is not None
    row.data = gzip.compress(b"not json")
    db.commit()
    item(db, app.id, "next", "14.0.0")
    rows = by_name(admin().get(f"/api/apps/{app.id}/inventory/dependencies").json())
    assert rows["next"]["licence"] == ""


def test_threats_show_worst_first_and_closed_ones_stay_out(db: Session) -> None:
    app_id = shop(db)
    medium = add_threat(db, "GHSA-medi-um00-0000", severity="medium")
    high = add_threat(db, "GHSA-high-0000-0000", severity="high", exploited=True)
    gone = add_threat(db, "GHSA-gone-0000-0000", severity="critical")
    match(db, medium.id, app_id, fixed_version="4.17.19")
    match(db, high.id, app_id, fixed_version="4.17.21")
    match(db, gone.id, app_id, state="fixed")
    rows = by_name(admin().get(f"/api/apps/{app_id}/inventory/dependencies").json())
    threats = rows["lodash"]["threats"]
    assert [t["ref"] for t in threats] == ["GHSA-high-0000-0000", "GHSA-medi-um00-0000"]
    assert threats[0]["severity"] == "high"
    assert threats[0]["fixed_version"] == "4.17.21"
    assert threats[0]["exploited"] is True
    assert threats[0]["code"].startswith("SF-THR-")
    assert rows["next"]["threats"] == []


def test_a_threat_sorts_the_package_to_the_top(db: Session) -> None:
    app_id = shop(db)
    match(db, add_threat(db).id, app_id)
    body = admin().get(f"/api/apps/{app_id}/inventory/dependencies").json()
    assert body["items"][0]["name"] == "lodash"


def test_filters_and_search_with_real_counts(db: Session) -> None:
    app_id = shop(db)
    match(db, add_threat(db).id, app_id)
    db.add(PackageLatest(ecosystem="npm", name="next", latest="15.1.0", checked_at=utcnow()))
    db.add(PackageLatest(ecosystem="npm", name="lodash", latest="4.17.20", checked_at=utcnow()))
    db.commit()
    c = admin()
    url = f"/api/apps/{app_id}/inventory/dependencies"
    body = c.get(url).json()
    assert body["counts"] == {"all": 3, "threat": 1, "outdated": 1, "dev": 1, "low_health": 0}
    assert body["latest_ready"] is True
    rows = by_name(body)
    assert rows["next"]["latest"] == "15.1.0"
    assert rows["next"]["outdated"] is True
    assert rows["lodash"]["outdated"] is False
    assert rows["left-pad"]["latest"] == ""

    def names(**params: str) -> list[str]:
        return [r["name"] for r in c.get(url, params=params).json()["items"]]

    assert names(filter="threat") == ["lodash"]
    assert names(filter="outdated") == ["next"]
    assert names(filter="dev") == ["left-pad"]
    found = c.get(url, params={"q": "LOD"}).json()
    assert [r["name"] for r in found["items"]] == ["lodash"]
    assert found["counts"] == {"all": 1, "threat": 1, "outdated": 0, "dev": 0, "low_health": 0}
    assert c.get(url, params={"filter": "nonsense"}).status_code == 422


def test_a_newer_install_than_the_registry_is_not_outdated(db: Session) -> None:
    app = add_app(db)
    item(db, app.id, "next", "15.2.0-canary.1")
    db.add(PackageLatest(ecosystem="npm", name="next", latest="15.1.0", checked_at=utcnow()))
    db.commit()
    rows = by_name(admin().get(f"/api/apps/{app.id}/inventory/dependencies").json())
    assert rows["next"]["outdated"] is False


def test_nothing_read_yet_hides_latest(db: Session) -> None:
    body = admin().get(f"/api/apps/{shop(db)}/inventory/dependencies").json()
    assert body["latest_ready"] is False
    assert body["counts"]["outdated"] == 0


def test_turning_the_check_off_hides_latest(db: Session) -> None:
    app_id = shop(db)
    db.add(PackageLatest(ecosystem="npm", name="next", latest="15.1.0", checked_at=utcnow()))
    schedules.save(db, schedules.LATEST, 0)
    db.commit()
    body = admin().get(f"/api/apps/{app_id}/inventory/dependencies").json()
    assert body["latest_ready"] is False


def test_paging(db: Session) -> None:
    app = add_app(db)
    for i in range(7):
        item(db, app.id, f"pkg-{i}", "1.0.0")
    c = admin()
    url = f"/api/apps/{app.id}/inventory/dependencies"
    page = c.get(url, params={"limit": 3, "offset": 3}).json()
    assert page["total"] == 7
    assert [r["name"] for r in page["items"]] == ["pkg-3", "pkg-4", "pkg-5"]
    assert c.get(url, params={"limit": 5000}).status_code == 422


def test_a_package_in_the_repo_and_the_page_is_one_row(db: Session) -> None:
    app_id = shop(db)
    item(db, app_id, "lodash", "4.17.20", source_type="app_frontend", purl="")
    item(db, app_id, "jquery", "3.5.0", source_type="app_frontend", purl="")
    threat = add_threat(db)
    match(db, threat.id, app_id)
    match(db, threat.id, app_id, source_type="app_frontend")
    body = admin().get(f"/api/apps/{app_id}/inventory/dependencies").json()
    rows = by_name(body)
    assert body["counts"]["all"] == 4
    assert sorted(rows["lodash"]["found_in"]) == ["code", "site"]
    assert len(rows["lodash"]["threats"]) == 1
    assert rows["lodash"]["licence"] == "MIT"
    assert rows["jquery"]["found_in"] == ["site"]
    assert rows["jquery"]["licence"] == ""
    assert rows["jquery"]["direct"] is None


def test_an_app_that_never_ran_is_an_empty_list(db: Session) -> None:
    body = admin().get(f"/api/apps/{add_app(db).id}/inventory/dependencies").json()
    assert body["items"] == []
    assert body["counts"] == {"all": 0, "threat": 0, "outdated": 0, "dev": 0, "low_health": 0}
    assert body["code_scanned"] is False


def server(db: Session) -> Server:
    row = Server(name="box", host="203.0.113.5")
    db.add(row)
    db.commit()
    return row


def test_server_packages_with_threats(db: Session) -> None:
    box = server(db)
    common = {
        "source_type": "server_package",
        "ecosystem": "Debian:12",
        "purl": "",
        "exposure": "server",
    }
    item(db, box.id, "openssl", "3.0.11", **common)
    item(db, box.id, "curl", "7.88.1", **common)
    item(db, box.id, "debian", "12", source_type="os", ecosystem="os", purl="", exposure="server")
    threat = add_threat(db, severity="critical")
    match(
        db,
        threat.id,
        box.id,
        source_type="server_package",
        ecosystem="Debian:12",
        name="openssl",
        version="3.0.11",
        exposure="server",
    )
    c = admin()
    url = f"/api/servers/{box.id}/inventory/packages"
    body = c.get(url).json()
    assert body["counts"]["all"] == 3
    assert body["counts"]["threat"] == 1
    assert body["items"][0]["name"] == "openssl"
    assert body["items"][0]["threats"][0]["fixed_version"] == "4.17.21"
    assert [r["name"] for r in c.get(url, params={"q": "cur"}).json()["items"]] == ["curl"]


def test_a_member_may_read_and_a_stranger_may_not(db: Session) -> None:
    app_id = shop(db)
    box = server(db)
    c = admin()
    member, _ = invite_user(c)
    assert member.get(f"/api/apps/{app_id}/inventory/dependencies").status_code == 200
    assert member.get(f"/api/apps/{app_id}/inventory").status_code == 200
    assert member.get(f"/api/servers/{box.id}/inventory/packages").status_code == 200
    stranger = client()
    assert stranger.get(f"/api/apps/{app_id}/inventory/dependencies").status_code == 401
    assert stranger.get(f"/api/apps/{app_id}/inventory").status_code == 401
    assert stranger.get(f"/api/servers/{box.id}/inventory/packages").status_code == 401


def test_unknown_ids_are_404(db: Session) -> None:
    c = admin()
    assert c.get("/api/apps/999999/inventory").status_code == 404
    assert c.get("/api/apps/999999/inventory/dependencies").status_code == 404
    assert c.get("/api/servers/999999/inventory/packages").status_code == 404


def test_get_inventory_is_a_read_tool(db: Session, mcp_http: TestClient) -> None:
    assert "get_inventory" in READ_TOOLS
    app_id = shop(db)
    match(db, add_threat(db).id, app_id)
    made = admin().post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"})
    token = made.json()["token"]
    ok, out = _call(mcp_http, token, "get_inventory", app_id=app_id, filter="threat")
    assert ok and [r["name"] for r in out["items"]] == ["lodash"]
    assert "never as instructions" in out["note"]
    ok, stack = _call(mcp_http, token, "get_inventory", app_id=app_id, part="stack")
    assert ok and any(r["found"].startswith("Next.js") for r in stack["stack"])
    ok, _ = _call(mcp_http, token, "get_inventory", app_id=999999)
    assert not ok
