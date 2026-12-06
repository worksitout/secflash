"""Tests for the Visuals page's routes against the database: data paths from open code issues with
a stored flow (fixed and expected issues left out, members may read, unknown app 404, no repo and
no code scan said as such, an entry's names and route), what sits in a folder (by issues, by the
files the code scan read,
drilling down), the open issue points in a time frame, and the issues list's id filter the page
uses for the rows under a picked line or block.

Uses: app.db, app.models, tests.helpers, tests.threat_fakes.
Used by: pytest (needs TEST_DATABASE_URL).
"""

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import CheckResult, Finding, Scan
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app

_n = 0


def _issue(
    db: Session,
    app_id: int,
    sev: str,
    file: str,
    *,
    cat: str = "sql",
    flow: list[tuple[str, str, int]] | None = None,
    status: str = "open",
) -> Finding:
    global _n
    _n += 1
    ev: dict[str, Any] = {"category": cat, "file": file, "line": 1}
    if flow:
        ev["flows"] = [
            {"line": 1, "steps": [{"kind": k, "file": f, "line": n} for k, f, n in flow]}
        ]
    f = Finding(
        app_id=app_id,
        fingerprint=f"{_n:064d}",
        source="code_scan",
        check_id=f"code.pattern.{cat}",
        category="code",
        severity=sev,
        title=f"issue {_n}",
        location=f"acme/shop/{file}",
        evidence=ev,
        status=status,
    )
    db.add(f)
    db.flush()
    return f


def test_paths_from_open_code_issues_with_a_flow(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    db.add(CheckResult(app_id=app.id, scan_id=None, source="code_scan", data={}))
    flow = [
        ("source", "api/search.py", 10),
        ("step", "db/query.py", 30),
        ("sink", "db/query.py", 41),
    ]
    sql = _issue(db, app.id, "critical", "db/query.py", flow=flow)
    xss = _issue(
        db,
        app.id,
        "medium",
        "web/page.py",
        cat="xss",
        flow=[("source", "api/search.py", 10), ("sink", "web/page.py", 9)],
    )
    _issue(db, app.id, "critical", "db/old.py", flow=flow, status="fixed")
    _issue(db, app.id, "critical", "db/ok.py", flow=flow, status="expected")
    _issue(db, app.id, "medium", "lib/no_flow.py")
    db.commit()
    c = client()
    setup_admin(c)
    member, _ = invite_user(c)
    r = member.get(f"/api/apps/{app.id}/visuals/paths")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["has_code"] is True and body["scanned_at"] is not None
    assert body["total"] == 2 and body["shown"] == 2
    assert body["entries_total"] == 1 and body["middles_total"] == 2
    assert [e["finding_id"] for e in body["edges"]] == [sql.id, xss.id]
    first = body["edges"][0]
    assert first["entry"] == "e:api/search.py:10" and first["middle"] == "m:db/query.py"
    assert first["sink"] == "s:sql" and first["end"] == "db/query.py:41"
    assert [s["label"] for s in body["sinks"]] == ["Database query", "Page output"]
    # A scan from before names were kept: none, no route, the file's name and line as the label.
    (entry,) = body["entries"]
    assert entry["names"] == [] and entry["route"] is None and entry["label"] == "search.py:10"
    assert c.get("/api/apps/999999/visuals/paths").status_code == 404


def test_an_entry_has_the_names_its_source_reads_and_its_route(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    f = _issue(
        db,
        app.id,
        "critical",
        "db/query.py",
        flow=[("source", "app/views.py", 10), ("sink", "db/query.py", 41)],
    )
    steps = f.evidence["flows"][0]["steps"]
    f.evidence = {
        **f.evidence,
        "flows": [
            {"line": 1, "steps": [{**steps[0], "names": ["password"], "route": "/login"}, steps[1]]}
        ],
    }
    db.commit()
    c = client()
    setup_admin(c)
    (entry,) = c.get(f"/api/apps/{app.id}/visuals/paths").json()["entries"]
    assert entry["names"] == ["password"] and entry["route"] == "/login"
    assert entry["label"] == "/login" and entry["kind"] == "signin"


def test_no_repo_and_no_scan_are_said(db: Session) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    body = c.get(f"/api/apps/{app.id}/visuals/paths").json()
    assert body["has_code"] is False and body["scanned_at"] is None and body["edges"] == []
    linked = add_app(db, "other", repo="acme/other")
    body = c.get(f"/api/apps/{linked.id}/visuals/paths").json()
    assert body["has_code"] is True and body["scanned_at"] is None and body["total"] == 0


def test_folders_count_open_issues_that_name_a_file(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    a = _issue(db, app.id, "critical", "api/routes/a.py")
    b = _issue(db, app.id, "medium", "api/services/b.py")
    _issue(db, app.id, "medium", "web/x.ts")
    _issue(db, app.id, "critical", "api/routes/gone.py", status="fixed")
    db.commit()
    c = client()
    setup_admin(c)
    body = c.get(f"/api/apps/{app.id}/visuals/folders").json()
    assert body["total"] == 3 and body["size_by"] == "issues" and body["path"] == ""
    api = body["blocks"][0]
    assert (api["path"], api["issues"], api["critical"], api["medium"]) == ("api", 2, 1, 1)
    assert api["finding_ids"] == [a.id, b.id] and api["kind"] == "folder"
    assert body["blocks"][1]["path"] == "web"
    inner = c.get(f"/api/apps/{app.id}/visuals/folders", params={"path": "api"}).json()
    assert [k["path"] for k in inner["blocks"]] == ["api/routes", "api/services"]
    assert c.get("/api/apps/999999/visuals/folders").status_code == 404


def test_folders_sized_by_the_files_the_newest_code_scan_read(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    _issue(db, app.id, "critical", "api/routes/a.py")
    folders = {"api": 12, "api/routes": 9, "api/*": 3, "core": 4}
    db.add(
        CheckResult(
            app_id=app.id, scan_id=None, source="code_scan", data={"patterns": {"folders": folders}}
        )
    )
    db.commit()
    c = client()
    setup_admin(c)
    body = c.get(f"/api/apps/{app.id}/visuals/folders").json()
    assert body["size_by"] == "files"
    assert [(b["path"], b["files"], b["issues"]) for b in body["blocks"]] == [
        ("api", 12, 1),
        ("core", 4, 0),
    ]


def test_open_issue_points_in_a_time_frame(db: Session) -> None:
    app = add_app(db)
    old = utcnow() - timedelta(days=40)
    for days, counts in (
        (40, {"critical": 2, "medium": 1, "info": 0}),
        (5, None),
        (2, {"critical": 1}),
    ):
        summary = {"open_counts": counts} if counts else {}
        db.add(
            Scan(
                app_id=app.id,
                kind="full",
                status="done",
                finished_at=utcnow() - timedelta(days=days),
                summary=summary,
            )
        )
    db.commit()
    c = client()
    setup_admin(c)
    url = f"/api/apps/{app.id}/visuals/open-issues"
    every = c.get(url).json()
    assert every["total"] == 2 and [p["critical"] for p in every["points"]] == [2, 1]
    assert every["points"][1]["medium"] == 0
    assert every["first_at"][:10] == old.date().isoformat()
    recent = c.get(url, params={"since": (utcnow() - timedelta(days=10)).date().isoformat()})
    assert recent.json()["total"] == 1
    assert c.get(url, params={"since": "not a day"}).status_code == 422


def test_issues_list_keeps_only_the_ids_asked_for(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    a = _issue(db, app.id, "critical", "a.py")
    _issue(db, app.id, "medium", "b.py")
    c_ = _issue(db, app.id, "info", "c.py")
    db.commit()
    c = client()
    setup_admin(c)
    r = c.get("/api/issues", params={"app_id": app.id, "id": [a.id, c_.id]})
    assert r.status_code == 200, r.text
    assert {i["id"] for i in r.json()["items"]} == {a.id, c_.id}
    assert r.json()["total"] == 2
    too_many = c.get("/api/issues", params={"id": list(range(1, 202))})
    assert too_many.status_code == 422
