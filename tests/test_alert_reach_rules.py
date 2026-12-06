"""Tests for the lines of Home's "Will you hear about it?" that need no database: each line's
states from what the other services report (a channel whose sends fail and since when, the timed
test alert off, first, sent or failed on a channel, updates on, off, stopped or unreadable, a
backup that is fresh, old, gone or was never set up, the restore test, unopened critical alerts,
the site content watch on, off or gone quiet), who gets a link, and when the block counts as
all fine.

Uses: app.services.alert_reach. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from app.services import alert_reach as reach
from app.services.alerts import CHANNELS

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)
SIX_HOURS = timedelta(hours=6)
NOV_14 = datetime(2026, 11, 14, 9, 0, tzinfo=UTC)


def _connected(*on: str) -> dict[str, bool]:
    return {channel: channel in on for channel in CHANNELS}


def _test(last: dict[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    base = {"enabled": True, "channels": ["discord", "email"], "next_at": NOW + timedelta(days=1)}
    return {**base, "last": last, **over}


def _last(*failed: str) -> dict[str, Any]:
    return {"id": 3, "at": NOW - timedelta(days=5), "failed": list(failed)}


def _watch(**over: Any) -> dict[str, Any]:
    base = {
        "checked_at": NOW - timedelta(hours=2),
        "error": "",
        "updates": {
            "auto": "on",
            "last_run_at": NOW - timedelta(hours=20),
            "last_run_stale": False,
        },
        "backup": {
            "known": True,
            "last_ok": NOW - timedelta(hours=5),
            "old": False,
            "missing": False,
            "alert_hours": 36,
        },
        "restore_test": None,
    }
    return {**base, **over}


def _backup(**over: Any) -> dict[str, Any]:
    return _watch(backup={**_watch()["backup"], **over})


# --- the alert channel ---


def test_no_channel_is_not_set_up_and_only_an_admin_gets_the_link() -> None:
    line = reach.channel_line(_connected(), {}, admin=True)
    assert (line.state, line.text) == ("off", "No alert channel is connected")
    assert line.href == "?integrations=channels"  # the pop-up on its Alert channels category
    assert reach.channel_line(_connected(), {}, admin=False).href == ""


def test_a_connected_channel_whose_sends_fail_is_named_with_the_date() -> None:
    line = reach.channel_line(_connected("discord"), {"discord": (False, NOV_14)}, admin=True)
    assert line.state == "attention"
    assert line.text == "Discord has failed since"
    assert (line.at, line.at_style) == (NOV_14, "date")
    assert line.note == "No other channel is connected."
    assert line.href == "?integrations=discord"


def test_one_failing_channel_beside_a_working_one_still_needs_attention() -> None:
    health = {"discord": (False, NOV_14), "email": (True, NOW - timedelta(hours=1))}
    line = reach.channel_line(_connected("email", "discord"), health, admin=False)
    assert (line.state, line.text, line.note) == ("attention", "Discord has failed since", "")
    assert line.href == ""


def test_several_failing_channels_are_all_named_from_the_oldest_date() -> None:
    health = {"slack": (False, NOW), "discord": (False, NOV_14)}
    line = reach.channel_line(_connected("slack", "discord"), health, admin=True)
    assert line.text == "Slack and Discord have failed since" and line.at == NOV_14


def test_a_working_channel_is_ok_with_its_last_message() -> None:
    sent = NOW - timedelta(hours=3)
    line = reach.channel_line(_connected("discord"), {"discord": (True, sent)}, admin=True)
    assert (line.state, line.text) == ("ok", "Discord connected, last message sent")
    assert (line.at, line.at_style, line.href) == (sent, "ago", "/settings/notifications")
    quiet = reach.channel_line(_connected("email", "ntfy"), {}, admin=True)
    assert (quiet.state, quiet.text) == ("ok", "Email and ntfy connected, nothing sent yet")


# --- the timed test alert ---


def test_no_test_line_while_it_is_off_or_has_no_channel() -> None:
    assert reach.test_line(_test(enabled=False)) is None
    assert reach.test_line(_test(channels=[])) is None


def test_the_test_line_first_sent_and_failed() -> None:
    first = reach.test_line(_test())
    assert first is not None
    assert (first.state, first.text, first.href) == ("ok", "First one goes out", "/alerts")
    assert (first.at, first.at_style) == (NOW + timedelta(days=1), "date")

    done = reach.test_line(_test(_last()))
    assert done is not None and (done.state, done.text) == ("ok", "Last one sent")
    assert (done.at, done.at_style) == (NOW - timedelta(days=5), "date")

    failed = reach.test_line(_test(_last("email", "discord")))
    assert failed is not None
    assert (failed.state, failed.text) == ("attention", "Last one failed on Email and Discord")


# --- automatic security updates ---


def test_updates_on_and_ran_recently() -> None:
    line = reach.updates_line(_watch(), SIX_HOURS, NOW, 7)
    assert (line.state, line.text, line.at_style) == ("ok", "On, last ran", "ago")
    assert line.href == "/servers/7#protection-auto_patches"


def test_updates_off_stopped_and_unreadable() -> None:
    def line(**updates: Any) -> reach.Line:
        watch = _watch(updates={**_watch()["updates"], **updates})
        return reach.updates_line(watch, SIX_HOURS, NOW, 7)

    assert (line(auto="off").state, line(auto="off").text) == ("attention", "Off")
    stopped = line(last_run_stale=True, last_run_at=NOW - timedelta(days=5))
    assert (stopped.state, stopped.text) == ("attention", "On, but stopped: last ran")
    assert stopped.at == NOW - timedelta(days=5)
    never = line(last_run_stale=True, last_run_at=None)
    assert (never.state, never.text) == ("attention", "On, but no run is recorded")
    cant = line(auto="unknown")
    assert (cant.state, cant.text) == ("unknown", "Can't read on this system")


def test_updates_when_the_watch_is_off_new_failed_or_gone_quiet() -> None:
    off = reach.updates_line(_watch(), None, NOW, 7)
    assert (off.state, off.href) == ("off", "/monitoring/schedules")
    assert off.text == "Not watched: the updates and backup watch is off"

    new = reach.updates_line(_watch(checked_at=None, updates=None), SIX_HOURS, NOW, 7)
    assert (new.state, new.text) == ("waiting", "No look yet")

    failed = _watch(updates=None, error="host-audit did not answer")
    line = reach.updates_line(failed, SIX_HOURS, NOW, 7)
    assert (line.state, line.text) == ("attention", "The last look failed")

    quiet = reach.updates_line(_watch(checked_at=NOW - timedelta(days=3)), SIX_HOURS, NOW, 7)
    assert (quiet.state, quiet.text) == ("attention", "The watch last looked")
    assert (quiet.at, quiet.href) == (NOW - timedelta(days=3), "/monitoring/schedules")


# --- backups and the restore test ---


def test_no_backup_recorded_is_not_set_up_and_links_to_the_backup_row() -> None:
    watch = _backup(known=False, last_ok=None)
    line = reach.backup_line(watch, SIX_HOURS, NOW, 7)
    assert (line.state, line.text) == ("off", "No backup is set up")
    assert line.href == "/servers/7#protection-backups"
    # Said once: no restore line beside it, and the same with the watch off.
    assert reach.restore_line(watch, 7) is None
    assert reach.backup_line(watch, None, NOW, 7).text == "No backup is set up"


def test_a_backup_is_judged_against_the_alert_setting() -> None:
    fresh = reach.backup_line(_backup(), SIX_HOURS, NOW, 7)
    assert (fresh.state, fresh.text, fresh.note) == ("ok", "Last good backup", "")
    assert (fresh.at, fresh.at_style) == (NOW - timedelta(hours=5), "ago")

    # Older than the setting now, though the watch's last look still found it fine.
    old = reach.backup_line(_backup(last_ok=NOW - timedelta(hours=40)), SIX_HOURS, NOW, 7)
    assert (old.state, old.note) == ("attention", "Older than 36 hours.")
    week = _backup(last_ok=NOW - timedelta(hours=40), alert_hours=168)
    assert reach.backup_line(week, SIX_HOURS, NOW, 7).state == "ok"

    no_alert = _backup(last_ok=NOW - timedelta(days=30), alert_hours=0)
    line = reach.backup_line(no_alert, SIX_HOURS, NOW, 7)
    assert (line.state, line.note) == ("ok", "The backup alert is off.")


def test_a_backup_record_that_is_gone_and_a_watch_that_is_off() -> None:
    gone = reach.backup_line(_backup(missing=True, last_ok=None), SIX_HOURS, NOW, 7)
    assert (gone.state, gone.text) == ("attention", "The record of the last good backup is gone")
    off = reach.backup_line(_backup(), None, NOW, 7)
    assert (off.state, off.href) == ("off", "/monitoring/schedules")


def test_the_restore_test_shows_only_with_backups() -> None:
    none = reach.restore_line(_watch(), 7)
    assert none is not None
    assert (none.state, none.text) == ("off", "No restore test yet")
    assert none.href == "/servers/7#protection-backups"
    ran = reach.restore_line(_watch(restore_test={"at": NOV_14, "user_id": 1}), 7)
    assert ran is not None
    assert (ran.state, ran.text, ran.at, ran.at_style) == (
        "ok",
        "Last restore test",
        NOV_14,
        "date",
    )


# --- unopened critical alerts and the site content watch ---


def test_unopened_critical_alerts_are_counted() -> None:
    assert (reach.unopened_line(0).state, reach.unopened_line(0).text) == ("ok", "None")
    one = reach.unopened_line(1)
    assert (one.state, one.text) == ("attention", "1 critical alert nobody has opened")
    assert one.href == "/alerts"
    assert reach.unopened_line(3).text == "3 critical alerts nobody has opened"
    assert reach.unopened_line(200).text == "200+ critical alerts nobody has opened"


def test_the_site_content_watch_on_off_and_gone_quiet() -> None:
    half_hour = timedelta(minutes=30)
    off = reach.site_line(None, None, 2, NOW)
    assert (off.state, off.text, off.href) == ("off", "Off", "/monitoring/schedules")
    on = reach.site_line(half_hour, NOW - timedelta(minutes=10), 2, NOW)
    assert (on.state, on.text, on.at_style) == ("ok", "On, last look", "ago")
    assert reach.site_line(half_hour, None, 2, NOW).state == "waiting"
    assert reach.site_line(half_hour, None, 0, NOW).text == "On, no website app to watch yet"
    quiet = reach.site_line(half_hour, NOW - timedelta(hours=7), 2, NOW)
    assert (quiet.state, quiet.text) == ("attention", "On, but the last look was")
    # A slow timer isn't "quiet" before four of its own gaps have passed.
    daily = timedelta(days=1)
    assert reach.site_line(daily, NOW - timedelta(days=3), 2, NOW).state == "ok"
    assert reach.site_line(daily, NOW - timedelta(days=5), 2, NOW).state == "attention"


# --- the block as a whole ---


def test_all_ok_needs_every_line_fine_and_forgives_cant_read() -> None:
    fine = [
        reach.channel_line(_connected("email"), {}, admin=True),
        reach.unopened_line(0),
    ]
    assert reach.all_ok(fine) is True
    cant = reach.Line("updates", "Automatic security updates", "unknown", "Can't read")
    assert reach.all_ok([*fine, cant]) is True
    assert reach.all_ok([*fine, reach.unopened_line(2)]) is False
    failed = reach.test_line(_test(_last("email")))
    assert failed is not None and reach.all_ok([*fine, failed]) is False
    assert reach.all_ok([*fine, reach.site_line(None, None, 1, NOW)]) is False


def test_the_headline_names_updates_and_backups_only_when_they_are_shown() -> None:
    alerts_only = [reach.unopened_line(0)]
    assert reach.headline(alerts_only) == "Alerts reach you."
    box = [
        reach.updates_line(_watch(), SIX_HOURS, NOW, 7),
        reach.backup_line(_watch(), SIX_HOURS, NOW, 7),
    ]
    assert reach.headline(box) == "Alerts reach you, updates and backups are on."
