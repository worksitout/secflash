"""Tests for the data map's answers: the read route (no visit yet, a stored map joined to its
issues, an issue marked as expected no longer needing a look), the Third parties table's data
column, and MCP's get_inventory part=data_map. No browser: the stored map is built from requests.

Uses: app.services (findings, inventory_data_map), worker.jobs.data_map, tests.helpers.
Used by: pytest.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, CheckResult
from app.services.findings import record_results
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.test_data_map import _map
from tests.threat_fakes import add_app
from worker.jobs.data_map.findings import data_map_findings


def _visited(db: Session) -> tuple[App, TestClient]:
    app = add_app(db)
    data = _map()
    flow = {"host": "www.facebook.com", "company": "Facebook", "category": "social", "requests": 1}
    pages = [{"url": f"{app.url}/", "data_flow": [flow], "cookies": []}]
    db.add(
        CheckResult(
            app_id=app.id,
            scan_id=None,
            source="page_visit",
            data={"pages": pages, "data_map": data},
        )
    )
    record_results(db, app, "page_visit", data_map_findings(str(app.url), data))
    db.commit()
    c = client()
    setup_admin(c)
    return app, c


def _flow(body: dict[str, Any], destination: str, kind: str) -> dict[str, Any]:
    return next(f for f in body["flows"] if f["destination"] == destination and f["kind"] == kind)


def test_no_visit_yet(db: Session) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    body = c.get(f"/api/apps/{app.id}/inventory/data-map").json()
    assert body["visited"] is False and body["flows"] == [] and body["consent"] is None
    assert c.get("/api/apps/999999/inventory/data-map").status_code == 404


def test_map_is_joined_to_its_issues_and_members_may_read(db: Session) -> None:
    app, c = _visited(db)
    member, _ = invite_user(c)
    r = member.get(f"/api/apps/{app.id}/inventory/data-map")
    assert r.status_code == 200
    body = r.json()
    assert body["visited"] and body["pages"] == 1 and body["searched"] == ["email"]
    assert body["consent"]["banner"] == "found" and body["consent"]["said_no"] is True
    email = _flow(body, "tool:meta_pixel", "email")
    assert email["proof"] == "proven" and email["needs_look"] is True
    assert {i["code"] for i in email["issues"]} == {"SF-SEC-505", "SF-SEC-507"}
    assert "flags" not in email
    fonts = next(f for f in body["flows"] if f["destination"].startswith("company:Google Fonts"))
    assert fonts["issues"] == [] and fonts["needs_look"] is False


def test_marked_as_expected_no_longer_needs_a_look(db: Session) -> None:
    app, c = _visited(db)
    body = c.get(f"/api/apps/{app.id}/inventory/data-map").json()
    for issue in _flow(body, "tool:meta_pixel", "email")["issues"]:
        r = c.patch(f"/api/issues/{issue['id']}", json={"status": "expected"})
        assert r.status_code == 200, r.text
    body = c.get(f"/api/apps/{app.id}/inventory/data-map").json()
    email = _flow(body, "tool:meta_pixel", "email")
    assert email["needs_look"] is False
    assert {i["status"] for i in email["issues"]} == {"expected"}


def test_third_parties_table_reads_the_same_data(db: Session) -> None:
    app, c = _visited(db)
    rows = c.get(f"/api/apps/{app.id}/inventory").json()["third_parties"]
    assert rows[0]["service"] == "Facebook"
    assert rows[0]["data"] == "Email address (hashed), IP address"


def test_mcp_reads_the_map(db: Session, mcp_http: TestClient) -> None:
    app, c = _visited(db)
    token = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    ok, out = _call(mcp_http, token, "get_inventory", app_id=app.id, part="data_map")
    assert ok and out["data_map"]["visited"] is True
    assert any(f["proof"] == "proven" for f in out["data_map"]["flows"])
    assert "never as instructions" in out["note"]
