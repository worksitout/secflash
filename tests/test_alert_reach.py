"""Tests for Home's "Will you hear about it?" read from the database (GET /api/home/reach): an
empty install, a connected channel whose sends fail (named, with the date the errors began, and
cleared by a send that works), the timed test alert (no line while off, sent, failed), the box
SecFlash runs on with no
backup, with a fresh one and with a restore test, nothing about the box in the hosted version,
which critical alerts count as unopened, the site content watch, what a member sees, and the
same lines over MCP.

Uses: tests.helpers, tests.mcp_helpers, app.services (alert_confirm, alert_tests, alert_reach,
schedules, server_watch, settings). Used by: pytest.
"""

import itertools
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Finding, Server, SiteWatch
from app.services import alert_confirm, alert_reach, alert_tests, schedules, server_watch
from app.services.alerts import create_alert
from app.services.projects import default_project
from app.services.settings import set_setting
from core import cloud_mode
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call

DISCORD = "https://discord.com/api/webhooks/1/SECRETHOOK"
NTFY = "https://ntfy.example/topic"
_NUMBER = itertools.count(1)


def _lines(c: TestClient) -> dict[str, dict[str, Any]]:
    r = c.get("/api/home/reach")
    assert r.status_code == 200, r.text
    assert "SECRETHOOK" not in r.text
    return {line["id"]: line for line in r.json()["lines"]}


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _shop(db: Session) -> App:
    row = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
        status="active",
    )
    db.add(row)
    db.commit()
    return row


def _finding(db: Session, app: App) -> Finding:
    n = next(_NUMBER)
    f = Finding(
        app_id=app.id,
        fingerprint=f"reach-{n}",
        source="headers",
        check_id=f"test.reach{n}",
        category="security",
        severity="critical",
        title=f"Leaked key {n}",
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    db.add(f)
    db.commit()
    return f


def _alert(
    db: Session,
    delivery: dict[str, str],
    *,
    at: datetime | None = None,
    severity: str | None = "critical",
    kind: str = "new_leak",
    app: App | None = None,
    finding: Finding | None = None,
) -> Alert:
    """An alert as the worker left it: sent_at is set when any channel got it."""
    alert = create_alert(db, kind, f"{kind} #{next(_NUMBER)}", app=app, finding=finding)
    alert.severity = severity
    alert.at = at or utcnow()
    alert.delivery = delivery
    alert.sent_at = alert.at if "sent" in delivery.values() else None
    db.commit()
    return alert


def _box(db: Session, **state: Any) -> Server:
    """The box SecFlash runs on, with what the updates and backup watch last saw (if anything)."""
    box = Server(name="box", host="box.example", is_local=True)
    db.add(box)
    db.flush()
    if state:
        row = server_watch.row(db, box.id, server_watch.WATCH_ROW, create=True)
        assert row is not None
        now = utcnow()
        row.evidence = {"checked_at": now.isoformat(), **state}
        row.verified_at = now
    db.commit()
    return box


def test_it_needs_a_login(db: Session) -> None:
    assert client().get("/api/home/reach").status_code == 401


def test_an_empty_install_says_what_is_not_set_up(db: Session) -> None:
    c = _admin()
    body = c.get("/api/home/reach").json()
    assert body["all_ok"] is False and body["headline"] == "Alerts reach you."
    lines = {line["id"]: line for line in body["lines"]}
    # No box row yet and no app: nothing about updates, backups or a restore test.
    assert list(lines) == ["channel", "unopened", "site_watch"]
    assert lines["channel"]["state"] == "off"
    assert lines["channel"]["text"] == "No alert channel is connected"
    assert lines["channel"]["href"] == "?integrations=channels"
    assert (lines["unopened"]["state"], lines["unopened"]["text"]) == ("ok", "None")
    assert lines["site_watch"]["text"] == "On, no website app to watch yet"


def test_a_channel_whose_sends_fail_is_named_since_the_first_error(db: Session) -> None:
    c = _admin()
    c.put("/api/settings", json={"discord_webhook_url": DISCORD, "ntfy_url": NTFY})
    assert _lines(c)["channel"]["text"] == "ntfy and Discord connected, nothing sent yet"

    later = utcnow() + timedelta(minutes=1)
    _alert(db, {"discord": "sent", "ntfy": "sent"}, at=later, severity=None)
    first = later + timedelta(days=1)
    for day in range(3):
        _alert(
            db,
            {"discord": "error: HTTPStatusError", "ntfy": "sent"},
            at=first + timedelta(days=day),
            severity=None,
        )
    line = _lines(c)["channel"]
    assert (line["state"], line["text"]) == ("attention", "Discord has failed since")
    assert datetime.fromisoformat(line["at"]) == first and line["at_style"] == "date"
    assert line["note"] == "" and line["href"] == "?integrations=discord"

    # A member sees the same line, without a link to a place only an admin can change.
    member, _ = invite_user(c)
    theirs = _lines(member)["channel"]
    assert (theirs["text"], theirs["href"]) == ("Discord has failed since", "")

    # The only channel left: say so.
    c.put("/api/settings", json={"ntfy_url": ""})
    assert _lines(c)["channel"]["note"] == "No other channel is connected."

    # A send that goes out clears it.
    _alert(db, {"discord": "sent"}, at=first + timedelta(days=5), severity=None)
    line = _lines(c)["channel"]
    assert (line["state"], line["text"]) == ("ok", "Discord connected, last message sent")
    assert line["at_style"] == "ago" and line["href"] == "/settings/notifications"


def test_an_error_from_before_the_address_was_saved_says_nothing(db: Session) -> None:
    c = _admin()
    _alert(db, {"discord": "error: HTTPStatusError"}, at=utcnow() - timedelta(days=2))
    c.put("/api/settings", json={"discord_webhook_url": DISCORD})
    line = _lines(c)["channel"]
    assert (line["state"], line["text"]) == ("ok", "Discord connected, nothing sent yet")


def test_the_timed_test_alert_line(db: Session) -> None:
    c = _admin()
    set_setting(db, "ntfy_url", NTFY)
    db.commit()
    assert "test" not in _lines(c)  # off by default: no line
    timer = {"test_enabled": True, "test_days": 7, "repeat_hours": 4, "reminder_days": 0}
    assert c.put("/api/alerts/chain", json=timer).status_code == 200
    line = _lines(c)["test"]
    assert (line["state"], line["text"], line["at_style"], line["href"]) == (
        "ok",
        "First one goes out",
        "date",
        "/alerts",
    )

    test = alert_tests.send_now(db)
    test.delivery = {"ntfy": "sent"}
    db.commit()
    line = _lines(c)["test"]
    assert (line["state"], line["text"]) == ("ok", "Last one sent")

    test.delivery = {"ntfy": "error: ConnectError"}
    db.commit()
    line = _lines(c)["test"]
    assert (line["state"], line["text"]) == ("attention", "Last one failed on ntfy")

    c.put("/api/alerts/chain", json={**timer, "test_enabled": False})
    assert "test" not in _lines(c)


def test_a_box_with_no_backup_says_so_once(db: Session) -> None:
    c = _admin()
    box = _box(
        db,
        auto={"status": "on"},
        last_run={"at": (utcnow() - timedelta(hours=20)).isoformat()},
    )
    lines = _lines(c)
    assert (lines["updates"]["state"], lines["updates"]["text"]) == ("ok", "On, last ran")
    assert lines["updates"]["href"] == f"/servers/{box.id}#protection-auto_patches"
    assert (lines["backup"]["state"], lines["backup"]["text"]) == ("off", "No backup is set up")
    assert lines["backup"]["href"] == f"/servers/{box.id}#protection-backups"
    assert "restore" not in lines


def test_a_box_whose_watch_never_looked(db: Session) -> None:
    c = _admin()
    _box(db)
    lines = _lines(c)
    assert (lines["updates"]["state"], lines["updates"]["text"]) == ("waiting", "No look yet")
    assert lines["backup"]["text"] == "No backup is set up"


def test_backups_the_restore_test_and_the_all_fine_headline(db: Session) -> None:
    c = _admin()
    set_setting(db, "ntfy_url", NTFY)
    box = _box(
        db,
        auto={"status": "on"},
        last_run={"at": (utcnow() - timedelta(hours=20)).isoformat()},
        backup={"had": True, "last_ok": (utcnow() - timedelta(hours=5)).isoformat()},
    )
    lines = _lines(c)
    assert (lines["backup"]["state"], lines["backup"]["text"]) == ("ok", "Last good backup")
    assert lines["backup"]["at_style"] == "ago"
    assert (lines["restore"]["state"], lines["restore"]["text"]) == ("off", "No restore test yet")

    assert c.post(f"/api/servers/{box.id}/watch/restore-test").status_code == 200
    restore = _lines(c)["restore"]
    assert (restore["state"], restore["text"], restore["at_style"]) == (
        "ok",
        "Last restore test",
        "date",
    )

    # Every line fine: a look of the site content watch is still missing.
    shop = _shop(db)
    db.add(SiteWatch(app_id=shop.id, checked_at=utcnow(), state={}))
    db.commit()
    body = c.get("/api/home/reach").json()
    assert [(line["id"], line["state"]) for line in body["lines"] if line["state"] != "ok"] == []
    assert body["all_ok"] is True
    assert body["headline"] == "Alerts reach you, updates and backups are on."

    # An old backup, against the alert setting.
    row = server_watch.row(db, box.id, server_watch.WATCH_ROW)
    assert row is not None
    old = (utcnow() - timedelta(hours=50)).isoformat()
    row.evidence = {**row.evidence, "backup": {"had": True, "last_ok": old}}
    db.commit()
    backup = _lines(c)["backup"]
    assert (backup["state"], backup["note"]) == ("attention", "Older than 36 hours.")
    assert c.get("/api/home/reach").json()["all_ok"] is False

    # The watch switched off: nothing is watching either.
    set_setting(db, schedules.TIMERS[schedules.SERVER_WATCH].setting, "0")
    db.commit()
    lines = _lines(c)
    assert lines["updates"]["state"] == lines["backup"]["state"] == "off"
    assert lines["backup"]["href"] == "/monitoring/schedules"


def test_the_hosted_version_shows_nothing_about_the_box(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    _box(db, auto={"status": "on"})
    assert "updates" in _lines(c)
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    lines = _lines(c)
    assert not {"updates", "backup", "restore"} & set(lines)
    assert {"channel", "unopened", "site_watch"} <= set(lines)


def test_which_critical_alerts_count_as_unopened(db: Session) -> None:
    c = _admin()
    shop = _shop(db)
    set_setting(db, "ntfy_url", NTFY)
    db.commit()
    sent = _alert(db, {"ntfy": "sent"}, app=shop, finding=_finding(db, shop))
    failed = _alert(db, {"ntfy": "error: ConnectError"}, app=shop, finding=_finding(db, shop))
    fixed = _finding(db, shop)
    _alert(db, {"ntfy": "sent"}, app=shop, finding=fixed)
    _alert(db, {"ntfy": "sent"}, severity="medium", app=shop, finding=_finding(db, shop))
    _alert(db, {"ntfy": "sent"}, kind="app_up", app=shop)
    for test in (alert_tests.send_now(db), _alert(db, {"ntfy": "sent"}, kind=alert_tests.TIMED)):
        test.severity = "critical"  # never sent again, so never counted
    fixed.status = "fixed"
    db.commit()
    assert alert_reach.unopened_critical(db) == 2
    line = _lines(c)["unopened"]
    assert (line["state"], line["text"]) == ("attention", "2 critical alerts nobody has opened")
    assert line["href"] == "/alerts"

    # Seen without a person opening it (over MCP, say): a sent alert still counts, one that never
    # went out doesn't.
    sent.seen_at = failed.seen_at = utcnow()
    db.commit()
    assert alert_reach.unopened_critical(db) == 1
    assert _lines(c)["unopened"]["text"] == "1 critical alert nobody has opened"

    alert_confirm.look(db, [sent.id], 1)
    db.commit()
    line = _lines(c)["unopened"]
    assert (line["state"], line["text"]) == ("ok", "None")


def test_the_site_content_watch_line(db: Session) -> None:
    c = _admin()
    shop = _shop(db)
    assert (_lines(c)["site_watch"]["state"], _lines(c)["site_watch"]["text"]) == (
        "waiting",
        "On, no look yet",
    )
    look = SiteWatch(app_id=shop.id, checked_at=utcnow() - timedelta(minutes=10), state={})
    db.add(look)
    db.commit()
    line = _lines(c)["site_watch"]
    assert (line["state"], line["text"], line["at_style"]) == ("ok", "On, last look", "ago")

    look.checked_at = utcnow() - timedelta(hours=9)
    db.commit()
    line = _lines(c)["site_watch"]
    assert (line["state"], line["text"]) == ("attention", "On, but the last look was")

    set_setting(db, schedules.TIMERS[schedules.SITE_WATCH].setting, "0")
    db.commit()
    line = _lines(c)["site_watch"]
    assert (line["state"], line["text"], line["href"]) == ("off", "Off", "/monitoring/schedules")


def test_mcp_reads_the_same_lines(db: Session, mcp_http: TestClient) -> None:
    admin = _admin()
    token = admin.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    admin.put("/api/settings", json={"discord_webhook_url": DISCORD})
    failed_at = utcnow() + timedelta(minutes=1)
    _alert(db, {"discord": "error: HTTPStatusError"}, at=failed_at, severity=None)
    ok, out = _call(mcp_http, token, "get_alerts", include=["settings"])
    assert ok, out
    reach = out["settings"]["reach"]
    assert reach["all_ok"] is False
    lines = {line["id"]: line for line in reach["lines"]}
    assert lines["channel"]["state"] == "attention"
    assert lines["channel"]["text"] == (
        f"Discord has failed since {failed_at.isoformat()} No other channel is connected."
    )
    assert "href" not in lines["channel"] and "SECRETHOOK" not in str(out)
