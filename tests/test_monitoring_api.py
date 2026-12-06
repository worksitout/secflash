"""Tests for Monitoring's own answers: the feed of what changed (real finding timelines only, with
which push brought an issue in), the setup steps ticked from real state, the wizard's finished mark
(admins only, one per install), and that no step ever carries a secret. Threats gain their plain
explanation here too.

Uses: the API client, app.models, app.services.settings, tests.helpers, tests.threat_fakes.
Used by: pytest.
"""

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Finding, FindingEvent, Scan, Server, ThreatMatch
from app.services.settings import set_setting
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app, add_threat


def _finding(db: Session, app: App, **over: Any) -> Finding:
    n = db.query(Finding).count()
    fields: dict[str, Any] = {
        "app_id": app.id,
        "fingerprint": f"fp{n}",
        "source": "headers",
        "check_id": "headers.csp_missing",
        "category": "security",
        "severity": "medium",
        "title": "No Content-Security-Policy",
    }
    row = Finding(**{**fields, **over})
    db.add(row)
    db.flush()
    return row


def _event(db: Session, finding: Finding, kind: str = "first_seen", hours: int = 1) -> None:
    db.add(FindingEvent(finding_id=finding.id, kind=kind, at=utcnow() - timedelta(hours=hours)))
    db.flush()


def _feed(c: TestClient) -> list[dict[str, Any]]:
    r = c.get("/api/monitoring/feed")
    assert r.status_code == 200, r.text
    return r.json()


def test_the_feed_needs_a_login() -> None:
    assert client().get("/api/monitoring/feed").status_code == 401


def test_the_feed_lists_new_fixed_and_came_back_with_their_code(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db)
    open_one = _finding(db, app)
    _event(db, open_one, "first_seen", hours=3)
    gone = _finding(db, app, title="Gone", status="fixed")
    _event(db, gone, "fixed", hours=2)
    back = _finding(db, app, title="Back")
    _event(db, back, "came_back", hours=1)
    db.commit()

    rows = _feed(c)
    assert [r["change"] for r in rows] == ["came_back", "fixed", "new"]
    row = rows[-1]
    assert row["title"] == "No Content-Security-Policy" and row["app_id"] == app.id
    assert row["app_name"] == "shop" and row["project"] == "Default"
    assert row["finding_id"] == open_one.id and row["status"] == "open"
    assert row["code"].startswith("SF-")


def test_the_feed_keeps_to_thirty_days_and_real_issues(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db)
    _event(db, _finding(db, app), hours=24 * 31)
    _event(db, _finding(db, app, status="expected", title="Marked"))
    _event(db, _finding(db, app, status="ignored", title="Ignored"))
    preview = add_app(db, "pr", parent_id=app.id)
    _event(db, _finding(db, preview, title="Preview"))
    db.commit()
    assert _feed(c) == []


def test_a_push_names_its_commit_and_a_schedule_does_not(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db, repo="me/shop")
    now = utcnow()
    push = Scan(
        app_id=app.id,
        kind="code_scan",
        trigger="commit",
        status="done",
        started_at=now - timedelta(hours=2),
        finished_at=now - timedelta(minutes=50),
    )
    weekly = Scan(
        app_id=app.id,
        kind="full",
        trigger="schedule",
        status="done",
        started_at=now - timedelta(hours=9),
        finished_at=now - timedelta(hours=7),
    )
    db.add_all([push, weekly])
    db.flush()
    db.add(
        CheckResult(
            app_id=app.id,
            scan_id=push.id,
            source="code_scan",
            data={"commit": "abcdef1234567890"},
        )
    )
    # A later scan moves Finding.scan_id on, so the push is found by when the issue appeared.
    pushed = _finding(
        db,
        app,
        source="code_scan",
        check_id="code.dependency",
        category="security",
        title="lodash has a hole",
        scan_id=weekly.id,
    )
    _event(db, pushed, hours=1)
    scheduled = _finding(db, app, source="code_scan", check_id="code.dependency", title="Other")
    _event(db, scheduled, hours=8)
    db.commit()

    rows = {r["title"]: r for r in _feed(c)}
    assert rows["lodash has a hole"]["push"] is True
    assert rows["lodash has a hole"]["commit"] == "abcdef1"
    assert rows["lodash has a hole"]["repo"] == "me/shop"
    assert rows["lodash has a hole"]["package"] is True
    assert rows["Other"]["push"] is False and rows["Other"]["commit"] == ""


def _setup(c: TestClient) -> dict[str, Any]:
    r = c.get("/api/monitoring/setup")
    assert r.status_code == 200, r.text
    return r.json()


def _items(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {i["id"]: i for s in body["steps"] for i in s["items"]}


def test_setup_starts_open_in_four_steps(db: Session) -> None:
    c = client()
    setup_admin(c)
    body = _setup(c)
    assert [s["id"] for s in body["steps"]] == ["watch", "sources", "timers", "alerts"]
    assert body["finished"] is False
    items = _items(body)
    assert items["apps"]["done"] is False and items["github"]["done"] is False
    assert items["alert_channels"]["done"] is False
    assert items["hosting"]["optional"] is True


def test_setup_ticks_from_real_state_and_never_shows_a_secret(db: Session) -> None:
    c = client()
    setup_admin(c)
    add_app(db, repo="me/shop")
    db.add(Server(name="box", host="box.example", is_local=True, health_at=utcnow()))
    set_setting(db, "github_token", "ghp_very_secret_value")
    set_setting(db, "hetzner_token", "hetzner_secret_value")
    set_setting(db, "discord_webhook_url", "https://discord.example/secret_hook")
    db.commit()

    r = c.get("/api/monitoring/setup")
    items = _items(r.json())
    assert items["apps"]["done"] is True and "1 app" in items["apps"]["detail"]
    assert items["repos"]["done"] is True and items["servers"]["done"] is True
    assert items["github"]["done"] is True and items["inside_checks"]["done"] is True
    assert items["hosting"]["done"] is True and "Hetzner Cloud" in items["hosting"]["detail"]
    assert items["alert_channels"]["done"] is True
    assert "secret" not in r.text


def test_timers_say_what_is_really_set(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "schedule_threats_minutes", "0")
    db.commit()
    items = _items(_setup(c))
    assert items["threat_sync"]["done"] is False
    assert items["threat_sync"]["detail"] == "Off"
    assert items["threat_sync"]["href"] == "/monitoring/schedules"


def test_finished_is_kept_for_the_whole_install_and_admins_set_it(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.put("/api/monitoring/setup", json={"finished": True})
    assert r.status_code == 200, r.text
    assert r.json()["finished"] is True
    assert _setup(c)["finished"] is True

    member, _ = invite_user(c)
    assert _setup(member)["finished"] is True
    assert member.put("/api/monitoring/setup", json={"finished": False}).status_code == 403


@pytest.mark.parametrize("kind", ["package", "malicious"])
def test_a_threat_has_a_plain_explanation_from_its_code(db: Session, kind: str) -> None:
    c = client()
    setup_admin(c)
    app = add_app(db)
    threat = add_threat(db, ref=f"GHSA-{kind}", kind=kind)
    db.add(
        ThreatMatch(
            threat_id=threat.id,
            source_type="app_sbom",
            source_id=app.id,
            ecosystem="npm",
            name="lodash",
            version="1.0.0",
            state="affects",
            fixed_version="",
            first_seen_at=utcnow(),
        )
    )
    db.commit()
    item = c.get("/api/threats").json()["items"][0]
    assert item["code"].startswith("SF-THR-")
    assert len(item["why"]) > 10
