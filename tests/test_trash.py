"""Tests for Trash: deleting an app, a project or a report moves it to Trash; an admin restores it
or deletes it for good (logged with the person); a trashed project takes its apps and restore
brings back only those; its address can't be added again; a running report is cancelled first;
the daily cleanup deletes what is 30 days old and logs "cleanup"; members see nothing.

Uses: tests.trash_helpers, app.services.trash. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Event, Finding, Project, Scan
from app.services import trash
from tests.helpers import invite_user
from tests.trash_helpers import add_app, add_project, admin, row, with_history
from worker.maintenance import prune_old_data

ALL = {"include_trashed": True, "include_archived": True}


def _events(db: Session, kind: str) -> list[Event]:
    return list(db.scalars(select(Event).where(Event.kind == kind).order_by(Event.id)))


def test_delete_moves_to_trash_and_restore_brings_it_back(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    with_history(db, app_id)
    assert c.delete(f"/api/apps/{app_id}").status_code == 204
    listed = c.get("/api/trash").json()
    assert [(i["kind"], i["id"], i["name"]) for i in listed] == [("app", app_id, "shop")]
    assert listed[0]["deleted_by"] == 1 and listed[0]["purge_at"] > listed[0]["deleted_at"]
    # Its issues and reports are untouched while it waits.
    assert db.scalar(select(Finding.id).where(Finding.app_id == app_id).execution_options(**ALL))
    assert c.post(f"/api/trash/app/{app_id}/restore").status_code == 204
    assert c.get("/api/trash").json() == []
    assert c.get(f"/api/apps/{app_id}").status_code == 200
    assert c.get("/api/issues").json()["total"] == 1


def test_delete_forever_runs_the_real_delete_and_logs_the_person(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    with_history(db, app_id)
    c.delete(f"/api/apps/{app_id}")
    assert c.delete(f"/api/trash/app/{app_id}").status_code == 204
    assert row(db, App, app_id) is None
    assert not db.scalar(
        select(Finding.id).where(Finding.app_id == app_id).execution_options(**ALL)
    )
    gone = _events(db, "app_removed")[-1]
    assert gone.user_name == "User 1" and gone.app_name == "shop"
    assert c.delete(f"/api/trash/app/{app_id}").status_code == 404  # not in Trash any more


def test_a_project_takes_its_apps_and_restore_brings_back_only_those(db: Session) -> None:
    c = admin()
    add_app(c, "base")  # the first app makes the default project
    project = add_project(c, "Client")
    early = add_app(c, "early", project)
    along = add_app(c, "along", project)
    assert c.delete(f"/api/apps/{early}").status_code == 204  # trashed on its own first
    assert c.delete(f"/api/projects/{project}").status_code == 204
    listed = c.get("/api/trash").json()
    assert {(i["kind"], i["name"]) for i in listed} == {
        ("app", "early"),
        ("project", "Client"),
    }
    assert next(i for i in listed if i["kind"] == "project")["note"] == "with 1 app"
    assert c.post(f"/api/trash/app/{along}/restore").status_code == 409  # its project is in Trash
    assert c.post(f"/api/trash/project/{project}/restore").status_code == 204
    assert {a["name"] for a in c.get("/api/apps").json()} == {"along", "base"}
    assert [i["name"] for i in c.get("/api/trash").json()] == ["early"]


def test_the_last_project_cannot_be_deleted(db: Session) -> None:
    c = admin()
    add_app(c, "base")
    only = c.get("/api/projects").json()[0]["id"]
    assert c.delete(f"/api/projects/{only}").status_code == 409


def test_a_trashed_address_cannot_be_added_again(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    c.delete(f"/api/apps/{app_id}")
    r = c.post("/api/apps", json={"url": "https://shop.example"})
    assert r.status_code == 409
    assert "Trash" in r.json()["detail"] and r.json()["trashed_app_id"] == app_id
    dup = c.post("/api/apps", json={"url": "https://other.example"}).json()["id"]
    r = c.post(f"/api/apps/{dup}/duplicate", json={"url": "https://shop.example"})
    assert r.status_code == 409 and "Trash" in r.json()["detail"]
    r = c.post(f"/api/apps/{dup}/address", json={"url": "https://shop.example"})
    assert r.status_code == 409 and "Trash" in r.json()["detail"]
    c.post(f"/api/trash/app/{app_id}/restore")
    r = c.post("/api/apps", json={"url": "https://shop.example"})
    assert r.status_code == 409 and "Trash" not in r.json()["detail"]


def test_a_project_name_in_trash_is_taken(db: Session) -> None:
    c = admin()
    add_app(c, "base")
    project = add_project(c, "Client")
    c.delete(f"/api/projects/{project}")
    r = c.post("/api/projects", json={"name": "client"})
    assert r.status_code == 409 and "Trash" in r.json()["detail"]


def test_a_report_that_is_running_is_cancelled_when_deleted(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    scan = Scan(app_id=app_id, kind="full", trigger="manual", status="queued")
    db.add(scan)
    db.commit()
    assert c.delete(f"/api/scans/{scan.id}").status_code == 204
    kept = row(db, Scan, scan.id)
    assert isinstance(kept, Scan) and kept.deleted_at is not None
    assert kept.status == "cancelled"
    assert c.get(f"/api/scans/{scan.id}").status_code == 404
    assert c.post(f"/api/trash/report/{scan.id}/restore").status_code == 204
    assert c.get(f"/api/scans/{scan.id}").status_code == 200


def test_deleting_an_app_cancels_its_running_reports(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    scan = Scan(app_id=app_id, kind="full", trigger="manual", status="queued")
    db.add(scan)
    db.commit()
    c.delete(f"/api/apps/{app_id}")
    assert row(db, Scan, scan.id).status == "cancelled"  # type: ignore[union-attr]


def test_the_daily_cleanup_deletes_what_is_30_days_old(db: Session) -> None:
    c = admin()
    old, recent = add_app(c, "old"), add_app(c, "recent")
    project = add_project(c, "Client")
    report = with_history(db, recent)
    for item in (f"/api/apps/{old}", f"/api/apps/{recent}", f"/api/projects/{project}"):
        c.delete(item)
    c.delete(f"/api/scans/{report}")  # a trashed report of a trashed app
    now = utcnow()
    db.execute(
        update(App)
        .where(App.id == old)
        .values(deleted_at=now - timedelta(days=31))
        .execution_options(**ALL)
    )
    db.execute(
        update(Project)
        .where(Project.id == project)
        .values(deleted_at=now - timedelta(days=31))
        .execution_options(**ALL)
    )
    db.commit()
    removed = prune_old_data(db)
    assert removed["trash_apps"] == 1 and removed["trash_projects"] == 1
    assert row(db, App, old) is None and row(db, App, recent) is not None
    assert [i["name"] for i in c.get("/api/trash").json()] == ["recent"]
    said = [e for e in _events(db, "app_removed") + _events(db, "project_removed")]
    assert {e.user_name for e in said} == {"cleanup"}
    # Trash is not live data: retention never touched the 'recent' app's rows.
    assert db.scalar(select(Finding.id).where(Finding.app_id == recent).execution_options(**ALL))


def test_purge_keeps_what_is_under_30_days(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    c.delete(f"/api/apps/{app_id}")
    db.execute(
        update(App).values(deleted_at=utcnow() - timedelta(days=29)).execution_options(**ALL)
    )
    db.commit()
    assert trash.purge_expired(db) == {}
    assert row(db, App, app_id) is not None


def test_members_do_not_see_trash(db: Session) -> None:
    c = admin()
    app_id = add_app(c, "shop")
    c.delete(f"/api/apps/{app_id}")
    member, _ = invite_user(c)
    assert member.get("/api/trash").status_code == 403
    assert member.post(f"/api/trash/app/{app_id}/restore").status_code == 403
    assert member.delete(f"/api/trash/app/{app_id}").status_code == 403


def test_a_report_can_be_named_and_the_name_cleared(db: Session) -> None:
    c = admin()
    scan_id = with_history(db, add_app(c, "shop"))
    r = c.patch(f"/api/scans/{scan_id}", json={"label": " Before launch "})
    assert r.json()["label"] == "Before launch"
    assert c.get(f"/api/scans/{scan_id}").json()["label"] == "Before launch"
    assert c.patch(f"/api/scans/{scan_id}", json={"label": ""}).json()["label"] is None
