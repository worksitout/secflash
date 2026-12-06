"""Tests for plan limits (app.services.limits): with none set nothing changes; each limit (apps,
reports a day, team size, the retention ceiling) refuses at its edge and not before, with a plain
message and the right status, on every path that creates the thing; attack-style checks are
refused for every trigger while their switch is off (the default in the hosted version); and
nothing in the dashboard or over MCP can change a limit.

Uses: tests.helpers, tests.mcp_helpers, app.services (limits, scans, retention), worker.main.
Used by: pytest.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, Invite, Scan
from app.services import limits, retention
from app.services.limits import Limits
from app.services.scans import ScanRefused, create_recheck, create_scan, retry_scan
from core import cloud_mode
from core.checks import attack_kinds
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _rpc, _token
from worker.main import queue_due_scans

TRIGGERS = ("manual", "first", "recheck", "schedule", "commit", "mcp", "deploy")


def _set(db: Session, **values: object) -> None:
    limits.put(db, Limits(**values))  # type: ignore[arg-type]
    db.commit()


def _add(c: TestClient, n: int) -> int:
    r = c.post("/api/apps", json={"url": f"https://app{n}.example"})
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def _app(db: Session, app_id: int) -> App:
    app = db.get(App, app_id)
    assert app is not None
    return app


def test_no_limit_set_changes_nothing(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    out = admin.get("/api/limits").json()
    assert out["limited"] is False and out["attack_checks"] is True
    assert [out[k] for k in ("apps", "reports_per_day", "team_size", "retention_days")] == [
        None
    ] * 4
    ids = [_add(admin, n) for n in range(3)]
    for _ in range(3):
        assert (
            admin.post("/api/scans", json={"app_id": ids[0], "kind": "headers"}).status_code == 201
        )
    r = admin.post("/api/scans", json={"app_id": ids[0], "kinds": ["zap_full"]})
    assert r.status_code == 201
    invite_user(admin)
    invite_user(admin, "second@example.com")
    assert admin.put("/api/settings/retention", json={"days": None}).status_code == 200
    assert admin.get("/api/settings/retention").json()["max_days"] is None
    assert limits.usage(db).model_dump() == {"apps": 3, "reports_today": 4, "people": 3}


def test_apps_stop_at_the_limit_on_every_way_to_add_one(db: Session, mcp_http: TestClient) -> None:
    admin, token, _ = _token("full")
    _set(db, apps=2)
    first = _add(admin, 1)
    _add(admin, 2)  # the second still fits
    r = admin.post("/api/apps", json={"url": "https://app3.example"})
    assert r.status_code == 403 and r.json()["detail"] == "This plan allows 2 apps."
    r = admin.post("/api/apps", json={"repo": "owner/name"})
    assert r.status_code == 403
    r = admin.post(f"/api/apps/{first}/duplicate", json={"url": "https://copy.example"})
    assert r.status_code == 403 and "2 apps" in r.json()["detail"]
    ok, text = _call(mcp_http, token, "add_app", url="https://mcp.example")
    assert not ok and "This plan allows 2 apps." in text
    ok, text = _call(mcp_http, token, "add_app", repo="owner/name")
    assert not ok and "This plan allows 2 apps." in text
    assert limits.usage(db).apps == 2


def test_previews_dont_count_as_apps(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    _set(db, apps=1)
    parent = _add(admin, 1)
    r = admin.post(f"/api/apps/{parent}/previews", json={"url": "https://pr-1.app1.example"})
    assert r.status_code == 201, r.text
    assert limits.usage(db).apps == 1
    assert admin.get("/api/limits").json()["usage"]["apps"] == 1


def test_one_app_reads_as_one_app(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    _set(db, apps=1)
    _add(admin, 1)
    r = admin.post("/api/apps", json={"url": "https://app2.example"})
    assert r.json()["detail"] == "This plan allows 1 app."


def test_reports_a_day_stop_at_the_limit_for_every_trigger(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    _set(db, reports_per_day=2)
    for _ in range(2):
        r = admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"})
        assert r.status_code == 201, r.text
    r = admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"})
    assert r.status_code == 429 and r.json()["detail"] == "This plan allows 2 reports a day"
    for trigger in TRIGGERS:
        with pytest.raises(ScanRefused, match="2 reports a day"):
            create_scan(db, _app(db, app_id), "headers", trigger=trigger)
    assert admin.get("/api/limits").json()["usage"]["reports_today"] == 2


def test_a_scheduled_report_waits_at_the_limit(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    app = _app(db, app_id)
    app.last_scan_at = utcnow() - timedelta(days=30)
    db.commit()
    _set(db, reports_per_day=1)
    assert queue_due_scans(db) == 1
    for scan in db.scalars(select(Scan)):
        scan.status = "done"
    app.last_scan_at = utcnow() - timedelta(days=30)
    db.commit()
    assert queue_due_scans(db) == 0


def test_deleting_a_report_doesnt_give_its_place_back(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    _set(db, reports_per_day=1)
    scan_id = admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"}).json()["id"]
    scan = db.get(Scan, scan_id)
    assert scan is not None
    scan.status = "done"
    db.commit()
    assert admin.delete(f"/api/scans/{scan_id}").status_code == 204
    r = admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"})
    assert r.status_code == 429


def test_reports_from_yesterday_dont_count(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    db.add(
        Scan(app_id=app_id, kind="full", status="done", created_at=utcnow() - timedelta(hours=25))
    )
    db.commit()
    _set(db, reports_per_day=1)
    assert admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"}).status_code == 201


def test_a_refused_report_isnt_counted(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    _set(db, reports_per_day=1)
    r = admin.post("/api/scans", json={"app_id": app_id, "kind": "code_scan"})  # no repo linked
    assert r.status_code == 400
    assert admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"}).status_code == 201


def test_team_size_counts_people_and_unused_links(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    _set(db, team_size=3)
    invite_user(admin)  # the second person
    r = admin.post("/api/auth/invites", json={})  # a link holds the third place
    assert r.status_code == 200, r.text
    link = r.json()["link"]
    r = admin.post("/api/auth/invites", json={})
    assert r.status_code == 403
    assert r.json()["detail"] == "This plan allows 3 people, counting invite links not used yet."
    assert limits.usage(db).people == 3
    invite_id = admin.get("/api/auth/invites").json()[0]["id"]
    # Sending a live link again takes no new place.
    assert admin.post(f"/api/auth/invites/{invite_id}/resend").status_code == 200
    assert link


def test_an_expired_link_gives_its_place_up_and_needs_one_to_come_back(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    _set(db, team_size=2)
    assert admin.post("/api/auth/invites", json={}).status_code == 200
    inv = db.scalars(select(Invite)).one()
    inv.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert admin.post("/api/auth/invites", json={}).status_code == 200  # the place was free
    assert admin.post(f"/api/auth/invites/{inv.id}/resend").status_code == 403


def test_a_link_from_before_the_plan_shrank_is_refused(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    invite_user(admin)
    link = admin.post("/api/auth/invites", json={}).json()["link"]
    _set(db, team_size=2)
    c = client()
    start = c.post("/api/auth/totp/start", json={"email": "late@example.com"}).json()
    r = c.post(
        "/api/auth/invites/accept",
        json={
            "token": link.rsplit("/", 1)[1],
            "email": "late@example.com",
            "password": "correct horse battery",
            "sealed": start["sealed"],
            "code": "000000",
        },
    )
    assert r.status_code == 403 and "2 people" in r.json()["detail"]


def test_retention_stops_at_the_plans_ceiling(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    assert admin.put("/api/settings/retention", json={"days": 365}).status_code == 200
    _set(db, retention_days=90)
    # A longer window saved before the plan is cut to the ceiling, for the cleanup too.
    assert retention.get_days(db) == 90
    out = admin.get("/api/settings/retention").json()
    assert out["days"] == 90 and out["max_days"] == 90
    for days in (180, 365, None):
        r = admin.put("/api/settings/retention", json={"days": days})
        assert r.status_code == 403, days
        assert r.json()["detail"] == "This plan keeps raw data 90 days at most."
    assert admin.put("/api/settings/retention", json={"days": 90}).status_code == 200
    assert admin.put("/api/settings/retention", json={"days": 30}).status_code == 200
    assert retention.get_days(db) == 30


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_attack_checks_are_refused_for_every_trigger_when_off(db: Session, trigger: str) -> None:
    admin = client()
    setup_admin(admin)
    app = _app(db, _add(admin, 1))
    _set(db, attack_checks=False)
    for kind in sorted(attack_kinds()):
        with pytest.raises(ScanRefused, match="Attack-style checks are not part of this plan") as e:
            create_scan(db, app, trigger=trigger, kinds=["headers", kind])
        assert e.value.status == 403
    create_scan(db, app, "headers", trigger=trigger)  # look-only checks still run


def test_attack_checks_off_in_the_dashboard_retry_and_recheck(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _add(admin, 1)
    r = admin.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_full"]})
    assert r.status_code == 201
    old = db.get(Scan, r.json()["id"])
    assert old is not None
    old.status = "failed"
    finding = Finding(
        app_id=app_id,
        fingerprint="f1",
        source="zap",
        check_id="zap.40012",
        category="security",
        severity="medium",
        title="XSS",
        location="https://app1.example/",
        evidence={"scan_type": "active"},
    )
    db.add(finding)
    db.commit()
    _set(db, attack_checks=False)
    r = admin.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_full"]})
    assert r.status_code == 403
    assert r.json()["detail"] == "Attack-style checks are not part of this plan"
    assert admin.post(f"/api/scans/{old.id}/retry").status_code == 403
    with pytest.raises(ScanRefused, match="not part of this plan"):
        retry_scan(db, old)
    with pytest.raises(ScanRefused, match="not part of this plan"):
        create_recheck(db, finding)
    out = admin.get("/api/limits").json()
    assert out["limited"] is True and out["attack_checks"] is False


def test_hosted_attack_checks_are_off_until_the_plan_turns_them_on(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = client()
    setup_admin(admin)
    app = _app(db, _add(admin, 1))
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    assert limits.attack_checks_allowed(db) is False and limits.is_limited(db) is True
    with pytest.raises(ScanRefused, match="not part of this plan"):
        create_scan(db, app, kinds=["zap_full"])
    _set(db, attack_checks=True)
    assert limits.is_limited(db) is False
    create_scan(db, app, kinds=["zap_full"])


def test_limits_cant_be_changed_from_the_dashboard_or_over_mcp(
    db: Session, mcp_http: TestClient
) -> None:
    admin, token, _ = _token("full")
    for method in (admin.put, admin.post, admin.patch):
        assert method("/api/limits", json={"apps": 99}).status_code in (404, 405)
    assert limits.get(db) == Limits()
    r = admin.put("/api/settings", json={limits.KEY: "{}"})
    assert r.status_code == 400 and "unknown settings" in r.json()["detail"]
    listed = _rpc(mcp_http, token, "tools/list", {}).json()["result"]["tools"]
    assert listed
    assert not [t["name"] for t in listed if "limit" in t["name"] or "plan" in t["name"]]


def test_members_read_the_limits_too(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    _set(db, apps=5)
    assert member.get("/api/limits").json()["apps"] == 5
    assert client().get("/api/limits").status_code == 401


def test_saved_limits_nobody_can_read_are_the_tightest(db: Session) -> None:
    from app.services.settings import set_setting

    set_setting(db, limits.KEY, "not json", secret=False)
    assert limits.get(db).apps == 1 and limits.attack_checks_allowed(db) is False
    set_setting(db, limits.KEY, '{"apps": 4, "from_a_newer_version": 1}', secret=False)
    assert limits.get(db) == Limits(apps=4)
