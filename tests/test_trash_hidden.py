"""Tests that a trashed app, project or report, and an archived app, is hidden everywhere: the
main read routes (every GET route that takes no id, found by walking the app), the routes that
open one thing by id, the MCP read tools, the counts and the gate that decides whether an app is
open. Also the two places the filter can't reach by itself: threat matches (no foreign key to
their app) and the report PDF's render call (no app or report in its address).

Uses: tests.trash_helpers, tests.mcp_helpers, app.visibility, app.services (app_gate, drift,
limits, report_pdf). Used by: pytest.
"""

import importlib
import json
import pkgutil
import re

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import app.routes as routes_pkg
from app.models import App, ReportPdf, Threat, ThreatMatch
from app.services import app_gate, drift, limits
from app.services.report_pdf import mint_token
from tests.helpers import client
from tests.mcp_helpers import _call, _token, _token_more
from tests.trash_helpers import add_app, add_project, row, with_history

# The log is the history: it keeps naming a trashed app (and says who trashed it). The Trash page
# is where trashed things are listed on purpose.
LOG = ("/api/events", "/api/events/export", "/api/trash", "get_activity")
HIDDEN = ("trashedapp", "trashedchild", "trashedprojectname", "archivedapp")


def _get_routes() -> list[str]:
    """Every GET path with no path parameter, from every router module."""
    out = []
    for mod in pkgutil.iter_modules(routes_pkg.__path__):
        router = getattr(importlib.import_module(f"app.routes.{mod.name}"), "router", None)
        for r in getattr(router, "routes", []):
            if isinstance(r, APIRoute) and "GET" in r.methods and "{" not in r.path:
                out.append(r.path)
    return sorted(set(out))


def _seed(db: Session):  # type: ignore[no-untyped-def]
    c, token, _ = _token("read")
    live = add_app(c, "liveapp")
    gone = add_app(c, "trashedapp")
    project = add_project(c, "trashedprojectname")
    child = add_app(c, "trashedchild", project)
    shelved = add_app(c, "archivedapp")
    report_of_live = with_history(db, live)
    for app_id in (gone, child, shelved):
        with_history(db, app_id)
    keep = with_history(db, live)
    assert c.delete(f"/api/apps/{gone}").status_code == 204
    assert c.delete(f"/api/projects/{project}").status_code == 204
    assert c.post(f"/api/apps/{shelved}/archive").status_code == 200
    assert c.delete(f"/api/scans/{report_of_live}").status_code == 204
    return (
        c,
        token,
        {
            "live": live,
            "gone": gone,
            "child": child,
            "shelved": shelved,
            "trashed_report": report_of_live,
            "kept_report": keep,
        },
    )


def test_no_read_route_shows_trash_or_archive(db: Session) -> None:
    c, _, ids = _seed(db)
    for path in _get_routes():
        r = c.get(path)
        assert r.status_code < 500, f"{path} gave {r.status_code}"
        text = "" if path in LOG else r.text.lower()
        if path == "/api/home":  # its feed also has lines about projects (added, moved to Trash)
            text = json.dumps({k: v for k, v in r.json().items() if k != "events"}).lower()
            assert "trashedapp" not in json.dumps(r.json()["events"]).lower()
        for marker in HIDDEN:
            assert marker not in text, f"{path} shows {marker}"
    # The lists that matter, checked for what they do show.
    assert [a["name"] for a in c.get("/api/apps").json()] == ["liveapp"]
    assert [p["name"] for p in c.get("/api/projects").json()] == ["My apps"]
    scans = c.get("/api/scans").json()
    assert {s["id"] for s in scans} == {ids["kept_report"]}


def test_opening_one_trashed_thing_by_id_answers_not_found(db: Session) -> None:
    c, _, ids = _seed(db)
    assert c.get(f"/api/apps/{ids['gone']}").status_code == 404
    assert c.get(f"/api/apps/{ids['child']}").status_code == 404
    assert c.get(f"/api/scans/{ids['trashed_report']}").status_code == 404
    assert c.get(f"/api/reports/{ids['trashed_report']}").status_code == 404
    assert c.get(f"/api/scans/{ids['kept_report']}").status_code == 200
    assert c.get(f"/api/issues?app_id={ids['gone']}").json()["items"] == []


def test_an_archived_app_opens_by_id_with_its_history(db: Session) -> None:
    c, _, ids = _seed(db)
    assert c.get(f"/api/apps/{ids['shelved']}").json()["status"] == "archived"
    assert [a["name"] for a in c.get("/api/apps?archived=true").json()] == ["archivedapp"]
    scans = c.get(f"/api/scans?app_id={ids['shelved']}").json()
    assert len(scans) == 1 and scans[0]["app_name"] == "archivedapp"
    issues = c.get(f"/api/issues?app_id={ids['shelved']}").json()
    assert json.dumps(issues).count("Issue") >= 1


def test_mcp_read_tools_do_not_see_trash_or_archive(db: Session, mcp_http: TestClient) -> None:
    c, token, ids = _seed(db)
    for tool in ("get_apps", "get_scans", "get_issues", "get_alerts", "get_activity"):
        ok, value = _call(mcp_http, token, tool)
        assert ok, (tool, value)
        text = "" if tool in LOG else json.dumps(value).lower()
        for marker in HIDDEN:
            assert marker not in text, f"{tool} shows {marker}"
    ok, value = _call(mcp_http, token, "get_apps", include_archived=True)
    assert ok and "archivedapp" in json.dumps(value)
    assert "trashedapp" not in json.dumps(value)
    ok, value = _call(mcp_http, token, "get_app", app_id=ids["gone"])
    assert not ok
    _, token2, _ = _token_more(c, "read")
    ok, value = _call(mcp_http, token2, "get_app", app_id=ids["shelved"])
    assert not ok


def test_counts_and_the_gate_leave_them_out(db: Session) -> None:
    c, _, ids = _seed(db)
    assert limits.usage(db).apps == 1
    assert app_gate.watched_apps(db) == [row(db, App, ids["live"])]
    gone = row(db, App, ids["gone"])
    shelved = row(db, App, ids["shelved"])
    assert isinstance(gone, App) and isinstance(shelved, App)
    assert app_gate.refusal(db, gone) == "app is in Trash"
    assert app_gate.refusal(db, shelved) == "app is archived"
    assert re.search(r"trash", app_gate.refusal(db, gone) or "", re.I)
    assert [a.id for a in db.scalars(drift.watched())] == [ids["live"]]


def _threat(db: Session, ref: str, *app_ids: int) -> None:
    threat = Threat(ref=ref, kind="package", title=f"Hole {ref}", severity="critical")
    db.add(threat)
    db.flush()
    for app_id in app_ids:
        db.add(
            ThreatMatch(
                threat_id=threat.id,
                source_type="app_sbom",
                source_id=app_id,
                ecosystem="npm",
                name="lodash",
                version="4.17.20",
                state="affects",
            )
        )
    db.commit()


def test_threats_leave_out_what_only_touches_trash_or_archive(
    db: Session, mcp_http: TestClient
) -> None:
    """A match names its app by a plain number, so the filter on every SELECT can't hide it."""
    c, token, ids = _seed(db)
    _threat(db, "GHSA-live-0001", ids["live"], ids["gone"], ids["shelved"])
    _threat(db, "GHSA-gone-0002", ids["gone"], ids["child"], ids["shelved"])
    listed = c.get("/api/threats").json()
    assert [t["ref"] for t in listed["items"]] == ["GHSA-live-0001"]
    assert [m["source_id"] for m in listed["items"][0]["matches"]] == [ids["live"]]
    assert c.get("/api/threats/summary").json()["affects"] == 1
    ok, value = _call(mcp_http, token, "get_threats", list="advisories")
    assert ok and "GHSA-gone-0002" not in json.dumps(value)
    assert "GHSA-live-0001" in json.dumps(value)


def _render(db: Session, pdf_id: int) -> tuple[int, dict[str, object]]:
    """What the worker's Chromium gets for this PDF: the token is made as its job would."""
    pdf = db.get_one(ReportPdf, pdf_id)
    pdf.status = "running"
    token = mint_token(db, pdf)
    db.commit()
    r = client().post("/api/render/report", headers={"X-Render-Token": token})
    return r.status_code, r.json()


def test_an_archived_apps_report_still_becomes_a_pdf_and_a_trashed_one_never(db: Session) -> None:
    c, _, ids = _seed(db)
    report = c.get(f"/api/scans?app_id={ids['shelved']}").json()[0]["id"]
    asked = c.post(f"/api/reports/{report}/pdf", json={"variant": "full"})
    assert asked.status_code == 202, asked.text
    status, bundle = _render(db, asked.json()["id"])
    assert status == 200
    # The same report the dashboard opens, its issue too: nothing of it was filtered away.
    opened = c.get(f"/api/reports/{report}").json()
    assert opened["app"]["name"] == "archivedapp" and len(opened["open"]) == 1
    made = bundle["report"]
    assert isinstance(made, dict) and made["open"] == opened["open"]

    gone = f"/api/reports/{ids['trashed_report']}/pdf"
    assert c.post(gone, json={"variant": "full"}).status_code == 404
    # Asked for before its report went to Trash: the render gets nothing.
    late = ReportPdf(scan_id=ids["trashed_report"], variant="full")
    db.add(late)
    db.commit()
    assert _render(db, late.id)[0] == 404
