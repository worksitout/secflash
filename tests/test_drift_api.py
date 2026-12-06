"""Tests for what is around the drift check: which apps get a look and how looks are spread out,
the timer and its limits, the light worker, the per-app switch (admins only), the rows in
Monitoring's feed, what the page is told about a look that couldn't read something, and the
cleanup.

Uses: worker (light, main, maintenance), worker.jobs.drift.run, app.models, app.services, the API
client, tests.drift_helpers, the fake test site. Used by: pytest.
"""

from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppChange, AppDrift, Finding, FindingEvent, Job
from app.services import retention, schedules
from app.services.monitoring_feed import MAX_ROWS
from tests.drift_helpers import add_app, look
from tests.helpers import client, invite_user, setup_admin
from tests.site.server import FakeSite
from worker import light, maintenance
from worker.jobs.drift.run import KIND, queue_due_drift
from worker.main import run_one

# --- which apps, and when ------------------------------------------------------------------------


def queued(db: Session) -> list[int]:
    jobs = db.scalars(select(Job).where(Job.kind == KIND, Job.status == "queued").order_by(Job.id))
    return [job.payload["app_id"] for job in jobs]


def finish_all(db: Session, at: datetime) -> None:
    """Stand in for the worker: every queued look ran at `at`."""
    for job in db.scalars(select(Job).where(Job.kind == KIND, Job.status == "queued")):
        app_id = job.payload["app_id"]
        row = db.get(AppDrift, app_id) or AppDrift(app_id=app_id, state={}, unread=[])
        row.checked_at = at
        db.add(row)
        job.status = "done"
    db.commit()


def test_looks_are_spread_out_one_app_per_pass(db: Session) -> None:
    now = utcnow()
    apps = [add_app(db, f"https://app{n}.example", f"app{n}") for n in range(3)]
    queue_due_drift(db, now=now)
    queue_due_drift(db, now=now)  # one is waiting: nothing more is queued
    assert queued(db) == [apps[0].id]
    for minute in (1, 2, 3, 4):
        finish_all(db, now + timedelta(minutes=minute - 1))
        queue_due_drift(db, now=now + timedelta(minutes=minute))
    assert db.query(Job).filter_by(kind=KIND).count() == 3  # each app once, then nothing is due
    finish_all(db, now + timedelta(minutes=3))
    queue_due_drift(db, now=now + timedelta(minutes=61))
    assert queued(db) == [apps[0].id]  # an hour after its own look, the oldest first


def test_only_live_website_apps_with_the_switch_on_get_a_look(db: Session) -> None:
    parent = add_app(db, "https://shop.example")
    add_app(db, "https://pr-1.shop.example", "preview", parent_id=parent.id)
    add_app(db, "https://new.example", "pending", status="pending")
    add_app(db, "https://old.example", "paused", status="paused")
    add_app(db, "", "repo only", repo="acme/shop")
    add_app(db, "https://quiet.example", "switched off", drift_checks=False)
    for _ in range(4):
        queue_due_drift(db)
        finish_all(db, utcnow())
    assert [j.payload["app_id"] for j in db.query(Job).filter_by(kind=KIND)] == [parent.id]


def test_a_pending_app_gets_no_look_and_holds_nobody_up(db: Session) -> None:
    pending = add_app(db, "https://not-yet.example", "pending", status="pending")
    live = add_app(db, "https://shop.example")
    for _ in range(2):
        queue_due_drift(db)
        finish_all(db, utcnow())
    assert [j.payload["app_id"] for j in db.query(Job).filter_by(kind=KIND)] == [live.id]
    # A look queued before it went back to pending makes no request either.
    assert look(db, pending) == [] and db.get(AppDrift, pending.id) is None


def test_a_look_at_an_app_switched_off_meanwhile_does_nothing(db: Session) -> None:
    app = add_app(db, "https://shop.example", drift_checks=False)
    assert look(db, app) == [] and db.get(AppDrift, app.id) is None


def test_the_timer_is_hourly_can_slow_down_and_can_be_off(db: Session) -> None:
    add_app(db, "https://shop.example")
    assert schedules.minutes(db, schedules.DRIFT) == 60
    with pytest.raises(schedules.ScheduleInvalid):
        schedules.save(db, schedules.DRIFT, 30)
    schedules.save(db, schedules.DRIFT, 0)
    queue_due_drift(db)
    assert queued(db) == []
    schedules.save(db, schedules.DRIFT, 6 * 60)
    queue_due_drift(db)
    assert len(queued(db)) == 1


def test_the_light_worker_queues_and_runs_the_job(
    db: Session, bad_app: FakeSite, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = add_app(db, bad_app.url)
    for other in ("health", "cloud_checks", "threat_sync", "latest"):
        monkeypatch.setattr(light, f"queue_due_{other}", lambda db: None)
    light.housekeeping(db)
    assert queued(db) == [app.id] and KIND in light.LIGHT_KINDS
    assert run_one(db, kinds=light.LIGHT_KINDS)
    job = db.query(Job).filter_by(kind=KIND).one()
    assert job.status == "done" and db.get_one(AppDrift, app.id).checked_at is not None


# --- the API -------------------------------------------------------------------------------------


def add_change(db: Session, app: App, title: str = "DNS MX records changed", **over: Any) -> None:
    fields: dict[str, Any] = {
        "app_id": app.id,
        "part": "dns",
        "severity": "medium",
        "title": title,
        "old_value": "mail.shop.example",
        "new_value": "mx.evil.example",
        "at": utcnow() - timedelta(hours=2),
    }
    db.add(AppChange(**{**fields, **over}))
    db.commit()


def test_drift_rows_join_the_feed_with_their_own_source(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db, "https://shop.example")
    preview = add_app(db, "https://pr-1.shop.example", "preview", parent_id=app.id)
    add_change(db, app)
    add_change(db, app, "Old news", at=utcnow() - timedelta(days=31))
    add_change(db, preview, "On a preview")
    finding = Finding(
        app_id=app.id,
        fingerprint="fp",
        source="headers",
        check_id="headers.csp_missing",
        category="security",
        severity="medium",
        title="No Content-Security-Policy",
    )
    db.add(finding)
    db.flush()
    db.add(FindingEvent(finding_id=finding.id, kind="first_seen", at=utcnow() - timedelta(hours=1)))
    db.commit()

    rows = c.get("/api/monitoring/feed").json()
    assert [(r["source"], r["change"]) for r in rows] == [("issue", "new"), ("drift", "changed")]
    drift = rows[1]
    assert drift["title"] == "DNS MX records changed" and drift["severity"] == "medium"
    assert (drift["old_value"], drift["new_value"]) == ("mail.shop.example", "mx.evil.example")
    assert drift["finding_id"] is None and drift["code"] == "" and drift["status"] == ""
    assert drift["app_name"] == "shop" and drift["project"] == "Default"
    assert (rows[0]["old_value"], rows[0]["finding_id"]) == ("", finding.id)


def test_the_feed_still_stops_at_its_limit(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db, "https://shop.example")
    now = utcnow()
    db.add_all(
        AppChange(app_id=app.id, part="scripts", severity="info", title=f"n{n}", at=now)
        for n in range(MAX_ROWS + 5)
    )
    db.commit()
    assert len(c.get("/api/monitoring/feed").json()) == MAX_ROWS


def test_the_page_is_told_what_the_last_look_couldnt_read(db: Session) -> None:
    c = client()
    assert c.get("/api/monitoring/drift").status_code == 401
    setup_admin(c)
    assert c.get("/api/monitoring/drift").json() == {"off": False, "last_at": None, "unread": []}
    app, fine = add_app(db, "https://shop.example"), add_app(db, "https://ok.example", "fine")
    at = utcnow()
    missed = [{"part": "DNS", "why": "the lookup failed for MX"}, {"part": "DNS", "why": "x"}]
    db.add(AppDrift(app_id=app.id, state={}, checked_at=at, unread=missed))
    db.add(AppDrift(app_id=fine.id, state={}, checked_at=at - timedelta(minutes=5), unread=[]))
    schedules.save(db, schedules.DRIFT, 0)
    db.commit()
    body = c.get("/api/monitoring/drift").json()
    assert body["off"] is True and body["last_at"] is not None
    assert [(u["app_name"], u["parts"]) for u in body["unread"]] == [("shop", ["DNS"])]


def test_only_an_admin_turns_an_apps_hourly_checks_off(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app = add_app(db, "https://shop.example")
    assert admin.get(f"/api/apps/{app.id}").json()["drift_checks"] is True
    assert member.patch(f"/api/apps/{app.id}", json={"drift_checks": False}).status_code == 403
    r = admin.patch(f"/api/apps/{app.id}", json={"drift_checks": False})
    assert r.status_code == 200 and r.json()["drift_checks"] is False
    queue_due_drift(db)
    assert queued(db) == []


def test_schedules_lists_the_timer_with_its_last_look(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db, "https://shop.example")
    db.add(AppDrift(app_id=app.id, state={}, checked_at=utcnow(), unread=[]))
    db.commit()
    row = next(r for r in c.get("/api/schedules").json()["checks"] if r["key"] == "drift")
    assert (row["label"], row["minutes"], row["min_minutes"]) == ("App changes", 60, 60)
    assert row["can_turn_off"] and row["last_at"] and row["next_at"]
    assert [o["minutes"] for o in row["options"]] == [60, 180, 360, 720, 1440, 0]


def test_old_rows_go_with_the_retention_window(db: Session) -> None:
    app = add_app(db, "https://shop.example")
    add_change(db, app, "Old", at=utcnow() - timedelta(days=91))
    add_change(db, app, "Recent", at=utcnow() - timedelta(days=89))
    assert "app_changes" in {rule.table for rule in retention.RAW}
    assert maintenance.prune_old_data(db)["app_changes"] == 1
    assert [row.title for row in db.scalars(select(AppChange))] == ["Recent"]
