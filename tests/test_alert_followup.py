"""Tests for the two follow-ups on alerts nobody dealt with. A critical alert nobody looked at
is sent again: after the set hours, with growing gaps, three times at most, marked as a repeat,
to its channels plus the second channel; not once it was opened in the dashboard, its issue
was opened, the link was used or its issues are dealt with; held by quiet hours unless the
alert itself goes through them; never for old alerts, test alerts or with the setting off.
Reminders are off until an admin switches them on (an admin's saved choice stays); then an open
critical issue gets a reminder: after the set days from its alert, grouped per app,
again every N days up to the cap, never while snoozed, ignored or fixed, and delivered like
any alert (quiet hours hold it). Also the Schedules rows and that MCP's "seen" doesn't count.

Uses: app.services (alert_followup, alert_confirm, channel_rules, alerts, settings),
worker.jobs (deliver, followup), worker.main, fastapi.testclient, respx. Used by: pytest.
"""

import itertools
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, AlertHold, App, Event, Finding, FindingNote, IssueReminder, Job, User
from app.services import alert_followup as followup
from app.services import channel_rules as rules
from app.services.alerts import DRILL, REMINDER, create_alert
from app.services.projects import default_project
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call
from worker.jobs.deliver import deliver
from worker.jobs.followup import resend
from worker.main import run_one

NTFY = "https://ntfy.example/followup"
HOOK = "https://hooks.example/followup"
NOON = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)
QUIET = {"quiet_start": "22:00", "quiet_end": "07:00", "quiet_tz": "Europe/Zagreb"}
RULE = {
    "all_apps": True,
    "app_ids": [],
    "kinds": None,
    "min_severity": None,
    "quiet_start": None,
    "quiet_end": None,
    "quiet_tz": None,
    "rate_minutes": 0,
}
_NUMBER = itertools.count(1)


@pytest.fixture
def sent() -> Any:
    with respx.mock(assert_all_called=False) as mock:
        yield (
            mock.post(NTFY).mock(return_value=httpx.Response(200)),
            mock.post(HOOK).mock(return_value=httpx.Response(200)),
        )


@pytest.fixture
def shop(db: Session) -> App:
    row = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
        status="active",
    )
    db.add(row)
    set_setting(db, "ntfy_url", NTFY)
    db.commit()
    return row


def _finding(db: Session, app: App, severity: str = "critical", seen: datetime = NOON) -> Finding:
    n = next(_NUMBER)
    f = Finding(
        app_id=app.id,
        fingerprint=f"followup-{n}",
        source="headers",
        check_id=f"test.followup{n}",
        category="security",
        severity=severity,
        title=f"Leaked key {n}",
        first_seen=seen,
        last_seen=seen,
    )
    db.add(f)
    db.commit()
    return f


def _sent_alert(
    db: Session,
    app: App | None = None,
    *findings: Finding,
    kind: str = "new_leak",
    severity: str | None = "critical",
    at: datetime = NOON,
) -> Alert:
    """An alert whose message went out on ntfy at `at`."""
    first = findings[0] if findings else None
    alert = create_alert(
        db, kind, f"{kind} #{next(_NUMBER)}", app=app, finding=first, also=findings[1:]
    )
    alert.severity = severity
    alert.at = alert.sent_at = at
    alert.delivery = {"ntfy": "sent"}
    db.commit()
    return alert


def _repeat_jobs(db: Session) -> list[int]:
    rows = db.scalars(select(Job).where(Job.kind == followup.REPEAT_KIND, Job.status == "queued"))
    return [int(j.payload["alert_id"]) for j in rows]


def _save(db: Session, **changes: Any) -> None:
    values = {"repeat_hours": 4, "repeat_channel": None, "reminder_days": 5, **changes}
    followup.save_config(db, values)
    db.commit()


# --- a critical alert nobody looked at ---------------------------------------------------------


def test_unopened_critical_alert_is_queued_after_the_set_hours(db: Session, shop: App) -> None:
    alert = _sent_alert(db, shop)
    assert followup.queue_due_repeats(db, NOON + 3 * HOUR) == 0
    assert followup.queue_due_repeats(db, NOON + 4 * HOUR + timedelta(minutes=1)) == 1
    assert _repeat_jobs(db) == [alert.id]
    # One job per alert: the next pass doesn't queue it again while that one waits.
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 0
    assert _repeat_jobs(db) == [alert.id]


def test_repeat_is_marked_and_gaps_grow_up_to_three(db: Session, shop: App, sent: Any) -> None:
    ntfy, _ = sent
    alert = _sent_alert(db, shop)
    at = NOON + 4 * HOUR
    assert resend(db, alert.id, now=at) == ["ntfy"]
    body = ntfy.calls.last.request.content.decode()
    assert body.startswith(f"Sent 4 hours ago and not opened.\n\n{alert.title}")
    assert ntfy.calls.last.request.headers["Title"] == f"SecFlash: Repeat: {alert.title}"
    db.refresh(alert)
    assert alert.resends == 1 and alert.resent_at == at
    event = db.scalars(select(Event).where(Event.kind == "alert_repeated")).one()
    assert event.data == {"alert_id": alert.id, "channels": ["ntfy"], "failed": 0}

    assert resend(db, alert.id, now=at + 7 * HOUR) == []  # the second comes 8 hours later
    assert resend(db, alert.id, now=at + 8 * HOUR) == ["ntfy"]
    assert resend(db, alert.id, now=at + 23 * HOUR) == []  # the third 16 hours after that
    assert resend(db, alert.id, now=at + 24 * HOUR) == ["ntfy"]
    assert ntfy.calls.last.request.content.decode().startswith("Sent 28 hours ago")
    db.refresh(alert)
    assert alert.resends == 3
    assert resend(db, alert.id, now=at + 30 * DAY) == []  # three times at most
    assert followup.queue_due_repeats(db, at + 60 * HOUR) == 0
    assert ntfy.call_count == 3


def test_repeat_through_the_worker(db: Session, shop: App, sent: Any) -> None:
    ntfy, _ = sent
    alert = _sent_alert(db, shop, at=utcnow() - 5 * HOUR)
    while run_one(db):  # the delivery job create_alert queued finds nothing left to do
        pass
    before = ntfy.call_count
    assert followup.queue_due_repeats(db, utcnow()) == 1
    assert run_one(db) is True
    db.refresh(alert)
    assert alert.resends == 1 and ntfy.call_count == before + 1
    assert db.scalars(select(Job).where(Job.kind == followup.REPEAT_KIND)).one().status == "done"


def test_opening_it_in_the_dashboard_stops_the_repeat(db: Session, shop: App) -> None:
    admin = client()
    setup_admin(admin)
    user = db.scalars(select(User)).one()
    one, many, rest = (_sent_alert(db, shop) for _ in range(3))
    assert admin.post(f"/api/alerts/{one.id}/seen").status_code == 200
    assert admin.post("/api/alerts/seen", json={"ids": [many.id]}).json() == {"changed": 1}
    for alert in (one, many):
        db.refresh(alert)
        assert alert.looked_at is not None and alert.looked_by == user.id
        assert alert.looked_via == "dashboard"
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 1
    assert _repeat_jobs(db) == [rest.id]
    assert admin.post("/api/alerts/seen-all").status_code == 204
    db.refresh(rest)
    assert rest.looked_at is not None
    assert resend(db, rest.id, now=NOON + 5 * HOUR) == []  # opened while the job waited
    feed = {a["id"]: a for a in admin.get("/api/alerts").json()}
    assert feed[one.id]["looked_at"] is not None and feed[one.id]["resends"] == 0


def test_opening_its_issue_stops_the_repeat(db: Session, shop: App) -> None:
    admin = client()
    setup_admin(admin)
    first, second = _finding(db, shop), _finding(db, shop)
    grouped = _sent_alert(db, shop, first, second, at=utcnow() - 5 * HOUR)
    other = _sent_alert(db, shop, _finding(db, shop), at=utcnow() - 5 * HOUR)
    assert admin.get(f"/api/issues/{second.id}").status_code == 200
    db.refresh(grouped)
    db.refresh(other)
    assert grouped.looked_via == "issue" and grouped.looked_at is not None
    assert other.looked_at is None  # an alert about another issue
    assert followup.queue_due_repeats(db, utcnow()) == 1
    assert _repeat_jobs(db) == [other.id]


def test_dealt_with_issues_stop_the_repeat(db: Session, shop: App) -> None:
    user = User(email="x@example.com", password_hash="x", totp_secret_enc="x")
    db.add(user)
    db.commit()
    cfg, late = followup.get_config(db), NOON + 5 * HOUR
    ignored, snoozed, fixed, assigned, open_one = (_finding(db, shop) for _ in range(5))
    ignored.status, snoozed.status, fixed.status = "ignored", "snoozed", "fixed"
    assigned.assignee_id = user.id
    db.commit()
    for f in (ignored, snoozed, fixed, assigned):
        assert not followup.repeat_due(db, _sent_alert(db, shop, f), cfg, late), f.status
    assert followup.repeat_due(db, _sent_alert(db, shop, open_one), cfg, late)
    # Several issues: one still open with nobody on it keeps the alert alive.
    assert followup.repeat_due(db, _sent_alert(db, shop, ignored, open_one), cfg, late)
    assert not followup.repeat_due(db, _sent_alert(db, shop, ignored, fixed), cfg, late)
    # About no issue (a critical detection): only looking at it counts.
    assert followup.repeat_due(db, _sent_alert(db, None, kind="detection"), cfg, late)


def test_what_is_never_sent_again(db: Session, shop: App) -> None:
    _sent_alert(db, shop, severity="medium")
    _sent_alert(db, shop, severity=None, kind="score_dropped")
    _sent_alert(db, None, kind="test")
    _sent_alert(db, None, kind=DRILL)
    _sent_alert(db, shop, kind=REMINDER)
    _sent_alert(db, shop, kind="app_up")
    user = User(email="x@example.com", password_hash="x", totp_secret_enc="x")
    db.add(user)
    db.commit()
    personal = _sent_alert(db, shop)
    personal.user_id = user.id  # made for one person: it has no channel to go out on again
    mine = _sent_alert(db, shop)
    never_sent = _sent_alert(db, shop)
    never_sent.sent_at = None  # from before follow-ups existed, or still held
    held = _sent_alert(db, shop)
    held.sent_at, held.delivery = None, {"ntfy": "held"}
    db.commit()
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 1
    assert _repeat_jobs(db) == [mine.id]


def test_repeats_off(db: Session, shop: App, sent: Any) -> None:
    alert = _sent_alert(db, shop)
    _save(db, repeat_hours=0)
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 0
    assert resend(db, alert.id, now=NOON + 5 * HOUR) == []
    _save(db, repeat_hours=1)
    assert followup.queue_due_repeats(db, NOON + 61 * timedelta(minutes=1)) == 1


def test_second_channel_gets_the_repeat_too(db: Session, shop: App, sent: Any) -> None:
    ntfy, hook = sent
    alert = _sent_alert(db, shop)
    _save(db, repeat_channel="webhook")
    cfg = followup.get_config(db)
    # Picked but not connected: skipped without a word.
    assert followup.repeat_targets(db, alert, cfg, NOON) == ["ntfy"]
    set_setting(db, "webhook_url", HOOK)
    db.commit()
    assert followup.repeat_targets(db, alert, cfg, NOON) == ["ntfy", "webhook"]
    assert resend(db, alert.id, now=NOON + 4 * HOUR) == ["ntfy", "webhook"]
    payload = hook.calls.last.request.read()
    assert b'"repeat":1' in payload.replace(b" ", b"")
    db.refresh(alert)
    assert alert.delivery == {"ntfy": "sent", "webhook": "sent"}
    assert ntfy.call_count == 1 and hook.call_count == 1


def test_pagerduty_is_paged_by_a_repeat_only_as_the_second_channel(db: Session, shop: App) -> None:
    set_setting(db, "pagerduty_key", "routing-key")
    db.commit()
    paged = _sent_alert(db, shop)
    paged.delivery = {"ntfy": "sent", "pagerduty": "sent"}
    skipped = _sent_alert(db, shop)
    skipped.delivery = {"ntfy": "sent", "pagerduty": "skipped"}
    db.commit()
    cfg = followup.get_config(db)
    assert followup.repeat_targets(db, paged, cfg, NOON) == ["ntfy"]  # it asks by itself
    _save(db, repeat_channel="pagerduty")
    cfg = followup.get_config(db)
    assert followup.repeat_targets(db, paged, cfg, NOON) == ["ntfy"]
    assert followup.repeat_targets(db, skipped, cfg, NOON) == ["ntfy", "pagerduty"]


def test_quiet_hours_hold_a_repeat_unless_the_alert_went_through_them(
    db: Session, shop: App, sent: Any
) -> None:
    ntfy, _ = sent
    rules.save_rule(db, "ntfy", {**RULE, **QUIET})
    db.commit()
    leak = _sent_alert(db, shop, at=datetime(2026, 11, 10, 17, 0, tzinfo=UTC))
    down = _sent_alert(db, shop, kind="app_down", at=datetime(2026, 11, 10, 17, 0, tzinfo=UTC))
    night = datetime(2026, 11, 10, 22, 0, tzinfo=UTC)  # 23:00 in Zagreb
    assert followup.queue_due_repeats(db, night) == 1
    assert _repeat_jobs(db) == [down.id]  # site down is sent at once, so its repeat is too
    assert resend(db, leak.id, now=night) == [] and ntfy.call_count == 0
    db.refresh(leak)
    assert leak.resends == 0  # not spent: it goes out once the channel is open
    morning = datetime(2026, 11, 11, 6, 30, tzinfo=UTC)
    assert followup.queue_due_repeats(db, morning) == 1
    assert sorted(_repeat_jobs(db)) == [leak.id, down.id]
    assert resend(db, leak.id, now=morning) == ["ntfy"]


def test_a_repeat_ignores_the_rate_limit_and_does_not_use_its_slot(
    db: Session, shop: App, sent: Any
) -> None:
    rules.save_rule(db, "ntfy", {**RULE, "rate_minutes": 60})
    at = NOON + 4 * HOUR
    rules.mark_sent(db, "ntfy", at - timedelta(minutes=5))
    db.commit()
    alert = _sent_alert(db, shop)
    assert resend(db, alert.id, now=at) == ["ntfy"]
    assert rules.rule_of(db, "ntfy").last_sent_at == at - timedelta(minutes=5)


def test_muted_app_gets_no_repeat(db: Session, shop: App) -> None:
    alert = _sent_alert(db, shop)
    shop.alerts_muted = True
    db.commit()
    assert followup.repeat_targets(db, alert, followup.get_config(db), NOON) == []
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 0


def test_failed_repeat_retries_then_counts(db: Session, shop: App) -> None:
    alert = _sent_alert(db, shop)
    with respx.mock(assert_all_called=False) as mock:
        mock.post(NTFY).mock(return_value=httpx.Response(500))
        with pytest.raises(RuntimeError):
            resend(db, alert.id, last_try=False, now=NOON + 4 * HOUR)
        db.refresh(alert)
        assert alert.resends == 0
        assert resend(db, alert.id, last_try=True, now=NOON + 4 * HOUR) == []
    db.refresh(alert)
    assert alert.resends == 1  # a broken channel can't make it loop


# --- an issue that stays open ------------------------------------------------------------------


def _reminders(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == REMINDER).order_by(Alert.id)))


@pytest.fixture
def reminders_on(db: Session, shop: App) -> None:
    """Reminders every 5 days, as an admin who switched them on at the top of Alerts."""
    _save(db, reminder_days=5)


def test_reminders_are_off_until_an_admin_switches_them_on(db: Session, shop: App) -> None:
    assert followup.get_config(db).reminder_days == 0
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    assert followup.queue_due_reminders(db, NOON + 30 * DAY) == 0
    assert _reminders(db) == []
    # A choice an admin saved stays: the default only applies while nothing is saved.
    _save(db, reminder_days=7)
    assert followup.get_config(db).reminder_days == 7
    assert followup.queue_due_reminders(db, NOON + 30 * DAY) == 1


@pytest.mark.usefixtures("reminders_on")
def test_open_critical_issue_gets_a_reminder_after_the_set_days(db: Session, shop: App) -> None:
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    assert followup.queue_due_reminders(db, NOON + 4 * DAY) == 0
    assert followup.queue_due_reminders(db, NOON + 5 * DAY + HOUR) == 1
    reminder = _reminders(db)[0]
    assert reminder.title == f"Still open after 5 days: {issue.title}"
    assert reminder.message == "shop" and reminder.app_id == shop.id
    assert reminder.finding_id == issue.id and reminder.severity == "critical"
    row = db.get(IssueReminder, issue.id)
    assert row is not None and row.count == 1
    # Not again on the next pass, nor before another 5 days.
    assert followup.queue_due_reminders(db, NOON + 5 * DAY + 2 * HOUR) == 0
    assert followup.queue_due_reminders(db, NOON + 9 * DAY) == 0
    assert followup.queue_due_reminders(db, NOON + 10 * DAY + 2 * HOUR) == 1
    assert _reminders(db)[1].title == f"Still open after 10 days: {issue.title}"


@pytest.mark.usefixtures("reminders_on")
def test_reminders_stop_at_the_cap(db: Session, shop: App) -> None:
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    made = sum(followup.queue_due_reminders(db, NOON + n * DAY) for n in range(1, 60))
    assert made == followup.REMINDER_MAX == 4
    assert db.get(IssueReminder, issue.id).count == 4
    # It came back and alerted again: the count starts over.
    _sent_alert(db, shop, issue, kind="issue_came_back", at=NOON + 70 * DAY)
    assert followup.queue_due_reminders(db, NOON + 76 * DAY) == 1
    db.expire_all()
    assert db.get(IssueReminder, issue.id).count == 1


@pytest.mark.usefixtures("reminders_on")
def test_several_issues_of_one_app_are_one_reminder(db: Session, shop: App) -> None:
    other = App(
        project_id=default_project(db).id, name="blog", url="https://blog.example", host="blog"
    )
    other.status = "active"
    db.add(other)
    db.commit()
    a, b = _finding(db, shop), _finding(db, shop)
    c = _finding(db, other)
    _sent_alert(db, shop, a, b)
    _sent_alert(db, other, c)
    assert followup.queue_due_reminders(db, NOON + 6 * DAY) == 2  # one alert per app
    by_app = {r.app_id: r for r in _reminders(db)}
    grouped = by_app[shop.id]
    assert grouped.title == "shop: 2 critical issues still open"
    assert grouped.message == f"{a.title} (6 days); {b.title} (6 days)"
    assert grouped.finding_ids == [a.id, b.id]
    assert by_app[other.id].title == f"Still open after 6 days: {c.title}"


@pytest.mark.usefixtures("reminders_on")
def test_no_reminder_while_hidden_fixed_or_never_alerted(db: Session, shop: App) -> None:
    ignored, snoozed, fixed, expected, medium, quiet = (
        _finding(db, shop),
        _finding(db, shop),
        _finding(db, shop),
        _finding(db, shop),
        _finding(db, shop, severity="medium"),
        _finding(db, shop),
    )
    ignored.status, snoozed.status, fixed.status = "ignored", "snoozed", "fixed"
    expected.status = "expected"
    db.commit()
    for f in (ignored, snoozed, fixed, expected, medium):
        _sent_alert(db, shop, f, severity=f.severity)
    unsent = _sent_alert(db, shop, quiet)
    unsent.sent_at = None  # its alert never went out (or is from before follow-ups existed)
    db.commit()
    assert followup.queue_due_reminders(db, NOON + 30 * DAY) == 0
    assert _reminders(db) == []
    # Opened again (the snooze ended): the wait starts from its own alert.
    snoozed.status = "open"
    db.commit()
    assert followup.queue_due_reminders(db, NOON + 30 * DAY) == 1


@pytest.mark.usefixtures("reminders_on")
def test_a_touched_issue_waits_again(db: Session, shop: App) -> None:
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    db.add(FindingNote(finding_id=issue.id, body="Waiting for the vendor", at=NOON + 3 * DAY))
    db.commit()
    assert followup.queue_due_reminders(db, NOON + 6 * DAY) == 0  # touched 3 days ago
    assert followup.queue_due_reminders(db, NOON + 8 * DAY + HOUR) == 1
    assert _reminders(db)[0].title == f"Still open after 8 days: {issue.title}"


@pytest.mark.usefixtures("reminders_on")
def test_no_reminders_for_paused_apps_previews_or_when_off(db: Session, shop: App) -> None:
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    shop.status = "paused"
    db.commit()
    assert followup.queue_due_reminders(db, NOON + 6 * DAY) == 0
    shop.status = "active"
    db.commit()
    _save(db, reminder_days=0)
    assert followup.queue_due_reminders(db, NOON + 6 * DAY) == 0
    _save(db, reminder_days=3)
    assert followup.queue_due_reminders(db, NOON + 3 * DAY + HOUR) == 1


@pytest.mark.usefixtures("reminders_on")
def test_a_reminder_is_delivered_like_any_alert(db: Session, shop: App, sent: Any) -> None:
    ntfy, _ = sent
    rules.save_rule(db, "ntfy", {**RULE, **QUIET, "kinds": ["new_leak"]})
    db.commit()
    issue = _finding(db, shop)
    _sent_alert(db, shop, issue)
    assert followup.queue_due_reminders(db, NOON + 6 * DAY) == 1
    reminder = _reminders(db)[0]
    night = datetime(2026, 11, 16, 22, 0, tzinfo=UTC)
    assert deliver(db, reminder.id, now=night)["ntfy"] == "held"  # quiet hours hold it
    assert db.scalars(select(AlertHold)).one().alert_id == reminder.id and ntfy.call_count == 0
    # And it isn't itself sent again, however long it stays unopened.
    reminder.sent_at = NOON
    db.commit()
    assert not followup.repeat_due(db, reminder, followup.get_config(db), NOON + 30 * DAY)
    # A muted app's reminder stays off the channels.
    shop.alerts_muted = True
    db.commit()
    second = create_alert(db, REMINDER, "Still open after 9 days: X", app=shop, severity="critical")
    db.commit()
    assert deliver(db, second.id, now=NOON)["ntfy"] == "muted"


# --- where it shows ----------------------------------------------------------------------------


def test_schedules_page_lists_the_follow_ups(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    rows = {r["key"]: r for r in admin.get("/api/schedules").json()["follow_ups"]}
    assert set(rows) == {"repeat", "reminder"}  # no channel: nothing about the test alert
    assert rows["repeat"]["every"] == "after 4 hours, then 8 and 16"
    assert rows["reminder"]["every"] == "off"  # off until an admin switches it on
    assert rows["repeat"]["href"] == "/settings/notifications"
    assert rows["reminder"]["href"] == "/alerts"  # its switch is at the top of Alerts
    set_setting(db, "ntfy_url", NTFY)
    _save(db, repeat_hours=0, reminder_days=0)
    rows = {r["key"]: r for r in admin.get("/api/schedules").json()["follow_ups"]}
    assert rows["test"]["every"] == "off" and rows["test"]["next_at"] is None  # off by default
    assert rows["test"]["name"] == "Test alert" and rows["test"]["href"] == "/alerts"
    assert rows["repeat"]["every"] == "off" and rows["reminder"]["every"] == "off"


def test_seen_over_mcp_is_not_a_person_looking(
    db: Session, shop: App, mcp_http: TestClient
) -> None:
    admin = client()
    setup_admin(admin)
    token = admin.post("/api/mcp-tokens", json={"name": "Claude", "scope": "full"}).json()["token"]
    alert = _sent_alert(db, shop)
    ok, out = _call(mcp_http, token, "update_alerts", mark_seen=[alert.id])
    assert ok and out == {"marked": 1}
    db.refresh(alert)
    assert alert.seen_at is not None and alert.looked_at is None
    assert followup.queue_due_repeats(db, NOON + 5 * HOUR) == 1
    ok, feed = _call(mcp_http, token, "get_alerts", include=["feed"])
    assert ok and feed["feed"]["alerts"][0]["looked_at"] is None
    assert feed["feed"]["alerts"][0]["sent_again"] == 0
