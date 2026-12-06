"""Tests for scheduled scans and monitoring: apps default to weekly and 0 turns the schedule off,
servers get scheduled audits after their first one, an issue that turns critical and a big score
drop alert, a server audit alerts on issues the last audit didn't have, and update_app_settings
over MCP
needs a full-access token.

Uses: worker.main, app.services (alerts, findings, scans, server_audits), the API and MCP
clients. Used by: pytest.
"""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Scan, Server, ServerAudit
from app.services.findings import record_results
from app.services.projects import default_project
from app.services.scans import maybe_close_scan
from app.services.server_audits import alert_new_issues
from core.findings import Category, FindingIn, Severity
from tests.mcp_helpers import _call, _token
from worker.main import queue_due_audits, queue_due_scans


def _app(db: Session, **kw: object) -> App:
    app = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
        **kw,
    )
    db.add(app)
    db.commit()
    return app


def _f(check: str, sev: Severity) -> FindingIn:
    return FindingIn(
        check_id=check, category=Category.security, severity=sev, title=check, location="x"
    )


def test_apps_default_to_weekly_and_off_means_off(db: Session) -> None:
    week_ago = utcnow() - timedelta(days=8)
    app = _app(db, last_scan_at=utcnow() - timedelta(days=2))
    assert app.schedule_hours == 168
    assert queue_due_scans(db) == 0  # scanned two days ago: not due on a weekly schedule
    app.last_scan_at = week_ago
    app.schedule_hours = 0
    db.commit()
    assert queue_due_scans(db) == 0  # off
    app.schedule_hours = 168
    db.commit()
    assert queue_due_scans(db) == 1
    scan = db.query(Scan).one()
    assert scan.trigger == "schedule" and scan.kind == "full"


def test_issue_turning_critical_alerts(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "x", [_f("headers.csp_missing", Severity.medium)])
    record_results(db, app, "x", [_f("headers.csp_missing", Severity.medium)])
    assert db.query(Alert).count() == 0  # medium, still open: nothing new
    record_results(db, app, "x", [_f("headers.csp_missing", Severity.critical)])
    alert = db.query(Alert).one()
    assert alert.kind == "issue_worse" and "now critical" in alert.title


def test_score_drop_alerts_after_a_scan(db: Session) -> None:
    app = _app(db)
    scan = Scan(app_id=app.id, kind="full", trigger="manual", status="running")
    db.add(scan)
    db.flush()
    maybe_close_scan(db, scan)
    assert app.score_snapshot and app.score_snapshot["security"] == 100
    assert db.query(Alert).count() == 0  # the first snapshot only keeps the scores

    # One medium issue (-8) is under the threshold; two more (-24 total) cross it.
    record_results(db, app, "x", [_f("a", Severity.medium)])
    scan2 = Scan(app_id=app.id, kind="full", trigger="schedule", status="running")
    db.add(scan2)
    db.flush()
    maybe_close_scan(db, scan2)
    assert db.query(Alert).filter_by(kind="score_dropped").count() == 0
    record_results(db, app, "x", [_f(c, Severity.medium) for c in ("a", "b", "c", "d")])
    scan3 = Scan(app_id=app.id, kind="full", trigger="schedule", status="running")
    db.add(scan3)
    db.flush()
    maybe_close_scan(db, scan3)
    alert = db.query(Alert).filter_by(kind="score_dropped").one()
    assert alert.message == "Security 92 to 68"


def _audit(db: Session, server: Server, findings: list[dict[str, str]], ago_days: int) -> None:
    at = utcnow() - timedelta(days=ago_days)
    db.add(
        ServerAudit(
            server_id=server.id, status="done", findings=findings, created_at=at, finished_at=at
        )
    )
    db.commit()


def test_servers_are_audited_on_their_schedule(db: Session) -> None:
    fresh = Server(name="new", host="new.example.com")
    off = Server(name="off", host="off.example.com", schedule_hours=0)
    due = Server(name="due", host="due.example.com")
    db.add_all([fresh, off, due])
    db.commit()
    assert due.schedule_hours == 168
    _audit(db, off, [], 30)
    _audit(db, due, [], 8)
    assert queue_due_audits(db) == 1  # never audited and off both wait
    queued = db.query(ServerAudit).filter_by(status="queued").one()
    assert queued.server_id == due.id
    assert queue_due_audits(db) == 0  # the new audit counts, even before it runs


def test_server_audit_alerts_on_new_issues(db: Session) -> None:
    server = Server(name="web", host="web.example.com")
    db.add(server)
    db.commit()
    ssh = {"check_id": "server.ssh_password", "location": "22", "severity": "medium"}
    ssh["title"] = "SSH"
    port = {"check_id": "server.risky_port", "location": "6379", "severity": "critical"}
    port["title"] = "Redis open"
    first = ServerAudit(server_id=server.id, status="done", findings=[ssh])
    db.add(first)
    db.commit()
    alert_new_issues(db, server, first)
    assert db.query(Alert).count() == 0  # the first audit stays quiet
    second = ServerAudit(server_id=server.id, status="done", findings=[ssh, port])
    db.add(second)
    db.commit()
    alert_new_issues(db, server, second)
    alert = db.query(Alert).one()
    assert alert.kind == "server_new_issue" and alert.message == "Redis open"
    assert alert.title == "web: 1 new server issue"


def test_schedule_over_the_api_and_mcp(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    app_id = c.post("/api/apps", json={"url": "https://sched.example"}).json()["id"]
    assert c.get(f"/api/apps/{app_id}").json()["schedule_hours"] == 168
    assert c.patch(f"/api/apps/{app_id}", json={"schedule_hours": 0}).status_code == 200
    assert c.patch(f"/api/apps/{app_id}", json={"schedule_hours": 721}).status_code == 422
    box = c.post("/api/servers", json={"name": "Box", "host": "box.example.com"}).json()
    assert box["schedule_hours"] == 168
    r = c.patch(f"/api/servers/{box['id']}", json={"schedule_hours": 24})
    assert r.json()["schedule_hours"] == 24

    ok, out = _call(mcp_http, token, "get_apps")
    assert ok and out["apps"][0]["schedule"] == "off"
    ok, msg = _call(mcp_http, token, "update_app_settings", schedule="weekly", app_id=app_id)
    assert not ok and "read-only" in msg

    r = c.post("/api/mcp-tokens", json={"name": "Full", "scope": "full"})
    full = r.json()["token"]
    ok, out = _call(mcp_http, full, "update_app_settings", schedule="monthly", app_id=app_id)
    assert ok and out["schedule_hours"] == 720
    ok, out = _call(mcp_http, full, "update_app_settings", schedule="off", server_id=box["id"])
    assert ok and out == {"server_id": box["id"], "schedule": "off", "schedule_hours": 0}
    ok, msg = _call(mcp_http, full, "update_app_settings", schedule="daily")
    assert not ok and "exactly one" in msg
    db.expire_all()
    assert db.get(App, app_id).schedule_hours == 720  # type: ignore[union-attr]
    assert db.get(Server, box["id"]).schedule_hours == 0  # type: ignore[union-attr]
