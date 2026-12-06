"""Tests for data retention: the setting (admins only; 30, 90 by default, 180, 365 days or forever)
and the worker's daily cleanup, by time travel. Raw data past the window goes per table (old check
results but the newest per app and check, scan jobs trimmed and other jobs removed, old audits'
raw data, read alerts, events, answered approvals); findings, their history,
scans and their summaries stay; forever keeps raw data but still clears what has a fixed life; the
cleanup runs once a day, in batches, and records what it removed.

Uses: worker.maintenance, app.models, app.services.retention, tests.helpers. Used by: pytest.
"""

from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import (
    Alert,
    App,
    CheckResult,
    Event,
    Finding,
    FindingEvent,
    Job,
    LoginAttempt,
    McpApproval,
    McpToken,
    Project,
    Scan,
    Server,
    ServerAudit,
    UserSession,
)
from app.services import retention
from tests.helpers import client, invite_user, setup_admin
from worker import maintenance


def _count(db: Session, model: type) -> int:
    return int(db.scalar(select(func.count()).select_from(model)) or 0)


def _world(db: Session, age_days: int) -> dict[str, int]:
    """One of each kind of row, `age_days` old, plus a fresh check result for the same check."""
    old = utcnow() - timedelta(days=age_days)
    project = Project(name="P")
    db.add(project)
    db.flush()
    app = App(name="a", url="https://a.example", host="a.example", project_id=project.id)
    db.add(app)
    db.flush()
    scan = Scan(app_id=app.id, kind="full", status="done", created_at=old, summary={"x": 1})
    db.add(scan)
    db.flush()
    db.add_all(
        [
            # Two old results of one check (the newer of them is not the newest) and one of
            # another check that is that check's newest: only the first goes.
            CheckResult(app_id=app.id, scan_id=scan.id, source="headers", data={"r": 1}, at=old),
            CheckResult(app_id=app.id, scan_id=scan.id, source="tls", data={"r": 2}, at=old),
            CheckResult(app_id=app.id, source="headers", data={"r": 3}, at=utcnow()),
            Job(
                kind="headers",
                scan_id=scan.id,
                status="failed",
                payload={"app_id": app.id},
                last_error="ValueError: boom\nTraceback ...",
                created_at=old,
            ),
            Job(kind="deliver_alert", status="done", payload={"alert_id": 1}, created_at=old),
            Job(kind="deliver_alert", status="queued", payload={"alert_id": 2}, created_at=old),
            Alert(kind="test", title="read", seen_at=old, at=old),
            Alert(kind="test", title="unread", at=old),
            Event(kind="scan_started", message="old", at=old),
            Event(kind="scan_started", message="new", at=utcnow()),
        ]
    )
    f = Finding(
        app_id=app.id,
        check_id="headers.csp",
        source="headers",
        fingerprint="fp",
        severity="medium",
        category="security",
        title="t",
        first_seen=old,
        last_seen=old,
    )
    db.add(f)
    db.flush()
    db.add(FindingEvent(finding_id=f.id, kind="opened", at=old))
    server = Server(name="s", host="s.example")
    db.add(server)
    db.flush()
    db.add_all(
        [
            ServerAudit(server_id=server.id, status="done", data={"raw": 1}, created_at=old),
            ServerAudit(server_id=server.id, status="done", data={"raw": 2}, created_at=old),
        ]
    )
    db.commit()
    return {"app": app.id, "scan": scan.id, "finding": f.id}


def test_raw_data_past_the_window_goes_the_rest_stays(db: Session) -> None:
    ids = _world(db, age_days=100)
    removed = maintenance.prune_old_data(db)
    assert removed["check_results"] == 1
    sources = db.scalars(select(CheckResult.source).order_by(CheckResult.id)).all()
    assert sources == ["tls", "headers"]  # the newest per check stay, however old
    # The scan's job keeps its row with the first line of its error; others go (live stay).
    job = db.scalar(select(Job).where(Job.scan_id == ids["scan"]))
    assert job is not None and job.payload == {} and job.last_error == "ValueError: boom"
    kinds = sorted(db.scalars(select(Job.status).where(Job.scan_id.is_(None))).all())
    assert kinds == ["queued"]

    assert db.scalars(select(Alert.title)).all() == ["unread"]
    assert db.scalars(select(Event.message)).all() == ["new"]
    audits = db.scalars(select(ServerAudit.data).order_by(ServerAudit.id)).all()
    assert audits == [{}, {"raw": 2}]  # the newest audit per server keeps its data
    # Always kept.
    assert db.get(Finding, ids["finding"]) is not None
    assert _count(db, FindingEvent) == 1
    scan = db.get(Scan, ids["scan"])
    assert scan is not None and scan.summary == {"x": 1}
    # Recorded for the setting.
    last = retention.last_cleanup(db)
    assert last is not None and last["days"] == 90 and last["removed"]["events"] == 1


def test_inside_the_window_nothing_raw_goes(db: Session) -> None:
    _world(db, age_days=60)
    assert maintenance.prune_old_data(db) == {}
    assert _count(db, Event) == 2 and _count(db, CheckResult) == 3


def test_a_shorter_window_and_time_travel(db: Session) -> None:
    _world(db, age_days=60)
    retention.set_days(db, 30)
    db.commit()
    assert maintenance.prune_old_data(db)["events"] == 1
    # A year on with 365 days: the "new" rows are now 400 days old and go too.
    retention.set_days(db, 365)
    db.commit()
    later = utcnow() + timedelta(days=400)
    assert maintenance.prune_old_data(db, now=later)["events"] == 1
    assert _count(db, Event) == 0


def test_forever_keeps_raw_data_but_clears_what_has_a_fixed_life(db: Session) -> None:
    _world(db, age_days=1000)
    retention.set_days(db, None)
    c = client()
    setup_admin(c)
    old = utcnow() - timedelta(days=40)
    db.add(LoginAttempt(email="x@example.com", ip="1.2.3.4", success=False, at=old))
    uid = db.scalars(select(UserSession.user_id)).first()
    db.add(UserSession(token_hash="h" * 64, user_id=uid, expires_at=old))
    db.commit()
    removed = maintenance.prune_old_data(db)
    assert removed == {"login_attempts": 1, "user_sessions": 1}
    assert _count(db, Event) >= 2 and _count(db, CheckResult) == 3
    assert retention.last_cleanup(db)["days"] is None  # type: ignore[index]


def test_answered_approvals_go_pending_ones_stay(db: Session) -> None:
    c = client()
    setup_admin(c)
    t = c.post("/api/mcp-tokens", json={"name": "T", "scope": "careful"}).json()
    old = utcnow() - timedelta(days=200)
    tok = db.get(McpToken, t["id"])
    assert tok is not None
    for status in ("done", "denied", "pending"):
        db.add(
            McpApproval(
                token_id=tok.id,
                tool="run_scan",
                call_hash=status,
                status=status,
                created_at=old,
                expires_at=old + timedelta(days=1),
            )
        )
    db.commit()
    assert maintenance.prune_old_data(db)["mcp_approvals"] == 2
    assert db.scalars(select(McpApproval.status)).all() == ["pending"]


def test_cleanup_runs_once_a_day_and_in_batches(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = utcnow() - timedelta(days=100)
    db.add_all([Event(kind="k", message=str(i), at=old) for i in range(7)])
    db.commit()
    monkeypatch.setattr(maintenance, "BATCH", 3)  # 3 + 3 + 1, each committed
    assert maintenance.daily_cleanup(db) is True
    assert _count(db, Event) == 0
    assert maintenance.daily_cleanup(db) is False  # not again today
    assert maintenance.daily_cleanup(db, now=utcnow() + timedelta(hours=25)) is True


def test_the_setting_is_admin_only_and_checked(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    r = admin.get("/api/settings/retention")
    assert r.status_code == 200
    body = r.json()
    assert body["days"] == 90 and body["last_cleanup"] is None
    assert {x["table"] for x in body["raw"]} >= {"check_results", "events", "jobs"}
    assert admin.put("/api/settings/retention", json={"days": None}).json()["days"] is None
    assert admin.put("/api/settings/retention", json={"days": 180}).json()["days"] == 180
    assert admin.put("/api/settings/retention", json={"days": 7}).status_code == 422
    assert member.get("/api/settings/retention").status_code == 403
    assert member.put("/api/settings/retention", json={"days": 30}).status_code == 403
    maintenance.prune_old_data(db)
    last = admin.get("/api/settings/retention").json()["last_cleanup"]
    assert last is not None and last["days"] == 180
