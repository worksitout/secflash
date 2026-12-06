"""Tests for the weekly digest: what it says (score change over the week, new / fixed / came back,
top 3 next steps from the built-in summary, uptime, open critical, links; never evidence or a
secret value), the schedule (due at the picked day and hour in its time zone, once per week, not
again after a restart, not days late, not at once when turned on after the slot), sending (email
to each person who opted in, one message per other channel, a failed target retried without
resending the rest), the opt-in and opt-out, the admin API (members refused, test digest queued
as a job, never sent in the request) and MCP get_alerts showing the schedule. The digest is
hidden for now (digest.WEEKLY_DIGEST_ON); these run with the switch on, and one test checks that
with it off nothing is queued or sent.

Uses: app.services (digest, digest_content), worker.jobs.digest, worker.main, tests.test_reports
helpers, respx. Used by: pytest.
"""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, FindingEvent, Job, Scan, User
from app.services import digest
from app.services import digest_content as content
from app.services.settings import get_setting, set_setting
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.test_reports import _f, _scan
from worker.jobs import digest as digest_job

NTFY = "https://ntfy.example/digest"
HOOK = "https://hooks.example/digest"
SECRET = "sk_live_51HdigestSECRETvalue000000"
# Monday 2026-10-26, 07:30 UTC = 08:30 in Zagreb (UTC+1 after the clocks went back).
MONDAY = datetime(2026, 10, 26, 7, 30, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _digest_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(digest, "WEEKLY_DIGEST_ON", True)


def _no_uptime(app: App) -> float | None:
    return 99.5


def _two_reports(db: Session, app: App) -> None:
    """Two reports 10 days ago and one now. This week: three issues are new, one came back after
    a fix, one was fixed. One new finding carries a secret value in its evidence."""
    old = _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.no_https", Severity.critical),
                _f("headers.hsts_missing", Severity.medium),
                _f("headers.permissions_policy_missing", Severity.medium),
            ]
        },
    )
    mid = _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.no_https", Severity.critical),
                _f("headers.permissions_policy_missing", Severity.medium),
            ]
        },
    )
    ten_days = utcnow() - timedelta(days=10)
    db.execute(update(Scan).where(Scan.id.in_([old.id, mid.id])).values(finished_at=ten_days))
    db.execute(update(FindingEvent).values(at=ten_days))  # all before the week
    first = db.get(Scan, old.id)
    assert first is not None
    first.summary = {**(first.summary or {}), "report_scores": {"overall": 50, "groups": {}}}
    m = db.get(Scan, mid.id)
    assert m is not None
    m.summary = {**(m.summary or {}), "report_scores": {"overall": 50, "groups": {}}}
    db.commit()
    leak = FindingIn(
        check_id="headers.version_leak",
        category=Category.security,
        severity=Severity.medium,
        title="Version leak, ask bob@corp.example",
        location="https://x/",
        evidence={"value": SECRET},
    )
    _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.no_https", Severity.critical),
                _f("headers.hsts_missing", Severity.medium),  # came back
                _f("headers.clickjacking", Severity.medium),
                _f("headers.referrer_policy_missing", Severity.medium),
                leak,
            ]
        },
    )


def _admin_app(db: Session) -> tuple[Any, App]:
    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    assert app is not None
    return c, app


def test_content_has_the_week_and_nothing_secret(db: Session) -> None:
    _, app = _admin_app(db)
    _two_reports(db, app)
    d = content.build(db, utcnow(), _no_uptime)
    [a] = d["apps"]
    assert a["name"] == app.name and a["link"].endswith(f"/apps/{app.id}/overview")
    assert a["score"] is not None and a["score_change"] == a["score"] - 50
    assert (a["new"], a["came_back"], a["fixed"]) == (3, 1, 1)
    assert a["open_critical"] == 1 and a["uptime_percent"] == 99.5
    # The top 3 of the built-in next steps: critical first, each with its code.
    steps = a["next_steps"]
    assert len(steps) == 3 and steps[0]["severity"] == "critical"
    assert steps[0]["code"] == "SF-SEC-201"
    assert d["totals"]["apps"] == 1 and d["totals"]["open_critical"] == 1
    text = content.text(d)
    assert "Score" in text and "this week" in text and "Next steps:" in text
    assert "1 came back" in text and "uptime 99.5%" in text
    payload = json.dumps(d)
    assert SECRET not in text + payload and "evidence" not in payload
    assert "bob@corp.example" not in text + payload


def test_content_with_no_apps_and_the_short_cap(db: Session) -> None:
    d = content.build(db, utcnow(), _no_uptime)
    assert d["apps"] == [] and "No apps yet." in content.text(d)
    many = {
        **d,
        "apps": [
            {
                "name": f"App {i}",
                "url": f"https://a{i}.example",
                "link": f"https://sf/apps/{i}/overview",
                "score": 90,
                "score_change": 0,
                "new": 0,
                "fixed": 0,
                "came_back": 0,
                "open_critical": 0,
                "uptime_percent": None,
                "next_steps": [],
            }
            for i in range(200)
        ],
    }
    short = content.short_text(many)
    assert len(short) <= content.SHORT_CAP and "more apps in the dashboard" in short
    assert "(no change this week)" in short


# --- the schedule -----------------------------------------------------------------------------


def _cfg(**kw: Any) -> digest.Config:
    return digest.Config(**{"enabled": True, "day": 0, "hour": 8, "tz": "Europe/Zagreb", **kw})


def test_due_at_the_picked_hour_in_its_time_zone() -> None:
    cfg = _cfg()
    assert digest.week_key(cfg, MONDAY) == "2026-W44"
    assert digest.slot(cfg, MONDAY) == datetime(2026, 10, 26, 7, 0, tzinfo=UTC)
    assert digest.due(cfg, MONDAY - timedelta(hours=1), "") is None  # 07:30 Zagreb: too early
    assert digest.due(cfg, MONDAY, "") == "2026-W44"
    assert digest.due(cfg, MONDAY, "2026-W44") is None  # already queued this week
    assert digest.due(cfg, MONDAY + timedelta(hours=14), "") == "2026-W44"  # late that day: ok
    assert digest.due(cfg, MONDAY + timedelta(days=1), "") is None  # days late: skip the week
    assert digest.due(_cfg(enabled=False), MONDAY, "") is None
    assert digest.due(_cfg(channels=[]), MONDAY, "") is None
    assert digest.next_slot(cfg, MONDAY, "2026-W44") == datetime(2026, 11, 2, 7, tzinfo=UTC)


def test_queued_once_per_week_even_after_a_restart(db: Session) -> None:
    digest.save_config(
        db, {"enabled": True, "day": 0, "hour": 8, "tz": "Europe/Zagreb", "channels": ["ntfy"]}
    )
    set_setting(db, digest.LAST_WEEK, "")
    db.commit()
    assert digest.queue_due_digest(db, MONDAY) is True
    assert get_setting(db, digest.LAST_WEEK) == "2026-W44"
    # A second loop, or a worker that restarted, finds the week recorded.
    assert digest.queue_due_digest(db, MONDAY + timedelta(minutes=1)) is False
    assert digest.queue_due_digest(db, MONDAY + timedelta(hours=3)) is False
    jobs = db.scalars(select(Job).where(Job.kind == digest.KIND)).all()
    assert len(jobs) == 1 and jobs[0].payload["week"] == "2026-W44"
    assert digest.queue_due_digest(db, MONDAY + timedelta(days=7)) is True  # next week


def test_turning_it_on_after_the_slot_waits_for_next_week(db: Session) -> None:
    now = datetime.now(UTC)
    day = now.weekday()
    digest.save_config(
        db, {"enabled": True, "day": day, "hour": 0, "tz": "UTC", "channels": ["email"]}
    )
    db.commit()
    assert digest.queue_due_digest(db, now) is False  # this week's 00:00 is past already


def test_check_refuses_bad_settings() -> None:
    with pytest.raises(digest.DigestInvalid, match="at least one channel"):
        digest.check({"enabled": True, "channels": []})
    with pytest.raises(digest.DigestInvalid, match="time zone"):
        digest.check({"tz": "Mars/Base", "channels": ["email"]})
    with pytest.raises(digest.DigestInvalid, match="Unknown channels"):
        digest.check({"channels": ["pigeon"]})
    assert digest.check({"enabled": False, "channels": []}).enabled is False


# --- sending ----------------------------------------------------------------------------------


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    sent: list[tuple[str, str, str]] = []

    def fake(db: Session, to: str, subject: str, body: str) -> str:
        sent.append((to, subject, body))
        return "sent"

    monkeypatch.setattr(digest_job, "send_mail", fake)
    return sent


def _connect(db: Session, channels: list[str]) -> None:
    set_setting(db, "smtp_host", "smtp.example")
    set_setting(db, "ntfy_url", NTFY)
    set_setting(db, "webhook_url", HOOK)
    digest.save_config(db, {"enabled": True, "day": 0, "hour": 8, "channels": channels})
    db.commit()


def _people(db: Session) -> tuple[User, User]:
    a = User(email="ana@example.com", password_hash="x", totp_secret_enc="x")
    b = User(email="ben@example.com", password_hash="x", totp_secret_enc="x")
    db.add_all([a, b])
    db.flush()
    digest.set_opt_in(db, a.id, True)
    db.commit()
    return a, b


@respx.mock
def test_sends_email_to_opted_in_people_and_once_per_channel(
    db: Session, mails: list[tuple[str, str, str]]
) -> None:
    _connect(db, ["email", "ntfy", "webhook"])
    _people(db)
    ntfy = respx.post(NTFY).mock(return_value=httpx.Response(200))
    hook = respx.post(HOOK).mock(return_value=httpx.Response(200))
    job = Job(kind=digest.KIND, payload={"week": "2026-W44", "done": []})
    db.add(job)
    db.commit()
    sent = digest_job.run_digest(db, job, uptime=_no_uptime)
    assert [m[0] for m in mails] == ["ana@example.com"]  # ben didn't opt in
    assert mails[0][1].startswith("[SecFlash] Weekly digest")
    assert ntfy.call_count == 1 and hook.call_count == 1
    body = json.loads(hook.calls[0].request.content)
    assert body["kind"] == "digest" and "totals" in body and "text" in body
    assert sorted(sent) == sorted(job.payload["done"]) and len(sent) == 3
    assert digest.last_sent(db) is not None
    # Run again (a retry, a restart): nobody gets it twice.
    assert digest_job.run_digest(db, job, uptime=_no_uptime) == []
    assert len(mails) == 1 and ntfy.call_count == 1


@respx.mock
def test_a_failed_channel_is_retried_alone(db: Session, mails: list[tuple[str, str, str]]) -> None:
    _connect(db, ["email", "ntfy"])
    _people(db)
    ntfy = respx.post(NTFY).mock(side_effect=[httpx.Response(500), httpx.Response(200)])
    job = Job(kind=digest.KIND, payload={"week": "2026-W44", "done": []})
    db.add(job)
    db.commit()
    with pytest.raises(RuntimeError, match="ntfy"):
        digest_job.run_digest(db, job, uptime=_no_uptime)
    db.refresh(job)
    assert [t for t in job.payload["done"] if t.startswith("email:")]  # kept across the failure
    assert digest_job.run_digest(db, job, uptime=_no_uptime) == ["ntfy"]
    assert len(mails) == 1 and ntfy.call_count == 2


def test_opting_out_stops_the_email(db: Session, mails: list[tuple[str, str, str]]) -> None:
    _connect(db, ["email"])
    a, _ = _people(db)
    digest.set_opt_in(db, a.id, False)
    db.commit()
    job = Job(kind=digest.KIND, payload={"week": "2026-W44", "done": []})
    db.add(job)
    db.commit()
    assert digest_job.run_digest(db, job, uptime=_no_uptime) == [] and mails == []


def test_turned_off_after_queueing_sends_nothing(
    db: Session, mails: list[tuple[str, str, str]]
) -> None:
    _connect(db, ["email"])
    _people(db)
    digest.save_config(db, {"enabled": False, "channels": ["email"]})
    job = Job(kind=digest.KIND, payload={"week": "2026-W44", "done": []})
    db.add(job)
    db.commit()
    assert digest_job.run_digest(db, job, uptime=_no_uptime) == [] and mails == []


def test_hidden_queues_and_sends_nothing(
    db: Session, mails: list[tuple[str, str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(digest, "WEEKLY_DIGEST_ON", False)
    _connect(db, ["email"])
    _people(db)
    digest.save_config(
        db, {"enabled": True, "day": 0, "hour": 8, "tz": "Europe/Zagreb", "channels": ["email"]}
    )
    set_setting(db, digest.LAST_WEEK, "")
    db.commit()
    assert digest.queue_due_digest(db, MONDAY) is False
    assert db.scalars(select(Job).where(Job.kind == digest.KIND)).all() == []
    assert digest.status(db, MONDAY)["next_at"] is None
    # One queued before it was hidden sends nothing either.
    job = Job(kind=digest.KIND, payload={"week": "2026-W44", "done": []})
    db.add(job)
    db.commit()
    assert digest_job.run_digest(db, job, uptime=_no_uptime) == [] and mails == []


# --- the API and MCP --------------------------------------------------------------------------


def test_admin_api_saves_and_queues_a_test(db: Session) -> None:
    c, _ = _admin_app(db)
    c.put("/api/settings", json={"ntfy_url": NTFY})
    out = c.get("/api/digest").json()
    assert out["enabled"] is False and out["channels"] == ["email"] and out["next_at"] is None
    assert out["ready"]["ntfy"] and not out["ready"]["email"]
    body = {"enabled": True, "day": 4, "hour": 9, "tz": "Europe/Zagreb", "channels": ["ntfy"]}
    r = c.put("/api/digest", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["day"] == 4 and r.json()["next_at"] is not None
    events = c.get("/api/events", params={"kind": "settings_changed"}).json()
    assert "Weekly digest changed: on, Friday at 09:00 (Europe/Zagreb), to ntfy" in [
        e["message"] for e in events
    ]
    bad = c.put("/api/digest", json={**body, "channels": []})
    assert bad.status_code == 400 and "at least one channel" in bad.json()["detail"]
    assert c.put("/api/digest", json={**body, "hour": 24}).status_code == 422

    t = c.post("/api/digest/test")
    assert t.status_code == 202 and t.json()["to"] == ["ntfy"]
    [job] = db.scalars(select(Job).where(Job.kind == digest.KIND)).all()
    assert job.payload["test"] is True and job.status == "queued"  # the worker sends it
    assert get_setting(db, digest.LAST_WEEK) in (
        "",
        digest.week_key(digest.get_config(db), datetime.now(UTC)),
    )


def test_test_digest_needs_a_connected_channel(db: Session) -> None:
    c, _ = _admin_app(db)
    c.put("/api/digest", json={"enabled": False, "channels": ["email"]})
    r = c.post("/api/digest/test")
    assert r.status_code == 400 and "connected" in r.json()["detail"]


def test_members_opt_in_but_cant_change_the_schedule(db: Session) -> None:
    admin, _ = _admin_app(db)
    member, _ = invite_user(admin, "mia@example.com")
    assert member.get("/api/digest").status_code == 403
    on = {"enabled": True, "channels": ["email"]}
    assert member.put("/api/digest", json=on).status_code == 403
    assert member.post("/api/digest/test").status_code == 403
    mine = member.get("/api/auth/account/digest").json()
    assert mine["opted_in"] is False and mine["email"] == "mia@example.com"
    assert member.put("/api/auth/account/digest", json={"opted_in": True}).json()["opted_in"]
    user = db.scalars(select(User).where(User.email == "mia@example.com")).one()
    assert [u.id for u in digest.recipients(db)] == [user.id]
    assert member.put("/api/auth/account/digest", json={"opted_in": False}).status_code == 200
    assert digest.recipients(db) == []


def test_mcp_get_alerts_shows_the_schedule(db: Session, mcp_http: Any) -> None:
    c, _ = _admin_app(db)
    token = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    digest.save_config(db, {"enabled": True, "day": 2, "hour": 7, "channels": ["email"]})
    db.commit()
    ok, out = _call(mcp_http, token, "get_alerts", include=["settings"])
    assert ok, out
    d = out["settings"]["digest"]
    assert d["enabled"] is True and d["day"] == 2 and d["hour"] == 7
    assert d["channels"] == ["email"] and d["people_opted_in"] == 0
