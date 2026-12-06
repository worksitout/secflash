"""Tests for the alert follow-up rules that need no database: when an unopened critical alert
is sent again (which alerts, the growing gaps, the cap), where the wait for an issue reminder
starts and what it says, how a channel rule
treats a timed test alert and a reminder, and the messages (a repeat; a reminder never pages).

Uses: app.models, app.services (alert_followup, channel_rules),
worker.jobs (channels, deliver, followup). Used by: pytest.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx
import pytest
from sqlalchemy.orm import Session

from app.models import Alert, ChannelRule
from app.services import alert_followup as followup
from app.services import channel_rules as rules
from app.services.alerts import DRILL, NEVER_FOLDED, REMINDER
from worker.jobs import channels
from worker.jobs.channels import Message, send_pagerduty
from worker.jobs.followup import repeat_message

NOON = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
# 23:00 in Zagreb in winter (UTC+1): inside 22:00 to 07:00 quiet hours.
NIGHT = datetime(2026, 11, 10, 22, 0, tzinfo=UTC)


def _alert(**changes: Any) -> Alert:
    values: dict[str, Any] = {
        "id": 7,
        "kind": "new_critical",
        "title": "shop: 2 new critical issues",
        "message": "",
        "severity": "critical",
        "at": NOON,
        "sent_at": NOON,
        "resends": 0,
        "delivery": {"ntfy": "sent"},
        "finding_ids": [],
    }
    return Alert(**{**values, **changes})


def _rule(**changes: Any) -> ChannelRule:
    rule = rules.default_rule("ntfy")
    for key, value in changes.items():
        setattr(rule, key, value)
    return rule


# --- a critical alert nobody looked at ---------------------------------------------------------


def test_only_critical_alerts_are_sent_again() -> None:
    assert followup.can_repeat(_alert())
    assert not followup.can_repeat(_alert(severity="medium"))
    assert not followup.can_repeat(_alert(severity=None))
    assert not followup.can_repeat(_alert(user_id=3))  # made for one person
    for kind in ("test", DRILL, REMINDER, "app_up", "server_up"):
        assert not followup.can_repeat(_alert(kind=kind)), kind
    assert followup.can_repeat(_alert(kind="app_down"))


def test_repeat_gaps_grow_and_stop_at_the_cap() -> None:
    assert followup.REPEAT_MAX == 3
    hours = timedelta(hours=1)
    assert followup.next_repeat_at(_alert(), 4) == NOON + 4 * hours
    again = _alert(resends=1, resent_at=NOON + 4 * hours)
    assert followup.next_repeat_at(again, 4) == NOON + 12 * hours  # 8 hours after the first
    twice = _alert(resends=2, resent_at=NOON + 12 * hours)
    assert followup.next_repeat_at(twice, 4) == NOON + 28 * hours  # then 16
    assert followup.next_repeat_at(_alert(resends=3, resent_at=NOON), 4) is None


def test_no_repeat_when_off_looked_at_or_never_sent() -> None:
    assert followup.next_repeat_at(_alert(), 0) is None
    assert followup.next_repeat_at(_alert(looked_at=NOON), 4) is None
    # From before follow-ups existed, or still held: nothing went out, so nothing repeats.
    assert followup.next_repeat_at(_alert(sent_at=None), 4) is None
    assert followup.next_repeat_at(_alert(kind="test"), 4) is None


def test_ago_words() -> None:
    assert followup.ago_words(timedelta(minutes=35)) == "35 minutes"
    assert followup.ago_words(timedelta(hours=1, minutes=10)) == "1 hour"
    assert followup.ago_words(timedelta(hours=4, minutes=2)) == "4 hours"
    assert followup.ago_words(timedelta(days=3)) == "3 days"
    assert followup.ago_words(timedelta(seconds=5)) == "1 minute"


def test_repeat_message_says_how_long_ago_and_keeps_the_link() -> None:
    body = "shop: leak\n\nhttps://sf.example/issues/3\n\nhttps://sf.example/c"
    msg = Message("shop: leak", "new_leak", body, {"id": 7, "text": body}, "critical")
    out = repeat_message(msg, _alert(resends=1), NOON + timedelta(hours=4, minutes=1))
    assert out.title == "Repeat: shop: leak"
    assert out.body.startswith("Sent 4 hours ago and not opened.\n\nshop: leak")
    assert out.body.endswith("https://sf.example/c")
    assert out.payload["repeat"] == 2 and out.payload["text"] == out.body
    assert out.severity == "critical" and out.kind == "new_leak"


def test_follow_up_settings_are_checked() -> None:
    cfg = followup.check({"repeat_hours": 12, "repeat_channel": "slack", "reminder_days": 0})
    assert (cfg.repeat_hours, cfg.repeat_channel, cfg.reminder_days) == (12, "slack", 0)
    assert followup.check({}) == followup.Config(4, None, 0)  # the defaults: reminders off
    for bad in (
        {"repeat_hours": 5},
        {"repeat_hours": True},
        {"reminder_days": 4},
        {"repeat_channel": "pigeon"},
    ):
        with pytest.raises(followup.FollowUpInvalid):
            followup.check(bad)
    assert "off" in followup.Config(0, None, 0).describe()


# --- an issue that stays open ------------------------------------------------------------------


def test_reminder_wait_starts_at_the_newest_of_alert_touch_and_reminder() -> None:
    day = timedelta(days=1)
    assert followup.reminder_base(NOON, None, None, 0) == (NOON, 0)
    assert followup.reminder_base(NOON, NOON + 2 * day, None, 0) == (NOON + 2 * day, 0)
    assert followup.reminder_base(NOON, NOON + 2 * day, NOON + 5 * day, 1) == (NOON + 5 * day, 1)
    # A newer alert (the issue came back) starts the count over.
    assert followup.reminder_base(NOON + 9 * day, None, NOON + 5 * day, 4) == (NOON + 9 * day, 0)


def test_reminder_text_for_one_issue_and_for_several() -> None:
    title, message = followup.reminder_text("shop", [("Leaked Stripe key", 5)])
    assert title == "Still open after 5 days: Leaked Stripe key" and message == "shop"
    items = [(f"Issue {n}", 5 + n) for n in range(7)]
    title, message = followup.reminder_text("shop", items)
    assert title == "shop: 7 critical issues still open"
    assert message.startswith("Issue 0 (5 days); Issue 1 (6 days)")
    assert message.endswith("and 2 more")
    assert followup.reminder_text("shop", [("X", 1)])[0] == "Still open after 1 day: X"


def test_a_reminder_never_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    class NoCalls(httpx.Client):
        def post(self, *_: Any, **__: Any) -> Any:
            raise AssertionError("a reminder must not page")

    monkeypatch.setattr(channels, "get_setting", lambda *_: "routing-key")
    db = cast(Session, None)  # the one setting it reads is patched
    reminder = Message("Still open after 5 days: X", REMINDER, "body", {"id": 1}, "critical")
    assert send_pagerduty(db, reminder, NoCalls()) == "skipped"
    with pytest.raises(AssertionError):  # the same alert as an ordinary critical one pages
        send_pagerduty(db, replace(reminder, kind="new_leak"), NoCalls())


# --- channel rules -----------------------------------------------------------------------------


def test_a_timed_test_waits_for_quiet_hours_and_ignores_the_rate_limit() -> None:
    quiet = _rule(quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb")
    held = rules._decide_timed_test(quiet, NIGHT)
    assert held.action == "hold" and held.reason == "quiet"
    assert held.release_at == datetime(2026, 11, 11, 6, 0, tzinfo=UTC)
    assert rules._decide_timed_test(quiet, NOON) == rules.SEND
    limited = _rule(rate_minutes=60, last_sent_at=NOON - timedelta(minutes=1))
    assert rules.rate_until(limited, NOON) is not None  # an ordinary alert would wait
    assert rules._decide_timed_test(limited, NOON) == rules.SEND


def test_a_timed_test_ignores_filters_but_not_a_channel_that_gets_nothing() -> None:
    picked = _rule(all_apps=False, app_ids=[1], kinds=["app_down"], min_severity="critical")
    assert rules._decide_timed_test(picked, NOON) == rules.SEND
    assert rules._decide_timed_test(_rule(kinds=[]), NOON) == rules.SKIP


def test_a_reminder_follows_the_rule_except_the_picked_kinds() -> None:
    reminder = _alert(kind=REMINDER, app_id=1)
    assert rules.passes(_rule(), reminder)
    assert rules.passes(_rule(kinds=["app_down"]), reminder)  # no switch of its own
    assert not rules.passes(_rule(kinds=[]), reminder)  # the channel gets nothing
    assert not rules.passes(_rule(all_apps=False, app_ids=[2]), reminder)
    assert rules.passes(_rule(min_severity="critical"), reminder)
    # Other kinds keep the kind filter.
    assert not rules.passes(_rule(kinds=["app_down"]), _alert(kind="new_leak", app_id=1))


def test_tests_and_reminders_are_never_folded() -> None:
    assert {"test", DRILL, REMINDER} <= NEVER_FOLDED
