"""Tests for the updates and backup watch's rules (worker.jobs.server.watch_rules.judge): each
problem starts when it should, is listed once in "alerted" so the job alerts when it starts and
not on every look, clears when it goes away, and a box that never had automatic updates or a
backup is never a problem. Plain dictionaries: no database, no host.

Uses: worker.jobs.server.watch_rules. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from worker.jobs.server.watch_rules import COUNT_ONLY, judge

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)
AUTO_ON = {
    "installed": True,
    "periodic": {"Unattended-Upgrade": "1", "Update-Package-Lists": "1"},
    "timer_enabled": True,
}
AUTO_OFF = {**AUTO_ON, "periodic": {"Unattended-Upgrade": "0"}}


def _ago(**kw: float) -> str:
    return (NOW - timedelta(**kw)).isoformat()


def _facts(at: datetime = NOW, **over: Any) -> dict[str, Any]:
    """A healthy box as seen at `at`, with the parts in `over` swapped."""
    backup = (at - timedelta(hours=5)).isoformat()
    ran = (at - timedelta(hours=6)).isoformat()
    facts: dict[str, Any] = {
        "unattended": AUTO_ON,
        "backup": {"last_ok": backup, "timer_enabled": True},
        "pending": {"readable": True, "source": "lists", "count": 0, "packages": [], "held": 0},
        "last_run": {"upgrade_ok_at": ran, "lists_ok_at": ran, "log": {}},
        "reboot": {"running": "6.8.0-45", "newest": "6.8.0-45", "reboot_needed": False},
    }
    return {**facts, **over}


def _look(
    before: dict[str, Any], facts: dict[str, Any], now: datetime = NOW, **kw: Any
) -> tuple[dict[str, Any], list[str]]:
    state, problems = judge(before, facts, now, backup_hours=kw.pop("backup_hours", 36), **kw)
    return state, [p.id for p in problems]


def test_a_healthy_box_has_no_problems() -> None:
    state, problems = _look({}, _facts())
    assert problems == [] and state["alerted"] == []
    assert state["auto"]["status"] == "on"
    assert state["last_run"] == {
        "at": _ago(hours=6),
        "stale": False,
        "log_errors": 0,
        "lists_at": _ago(hours=6),
    }
    assert state["pending"]["count"] == 0 and state["reboot"]["needed"] is False
    assert state["backup"]["last_ok"] == _ago(hours=5) and state["backup"]["had"] is True
    assert state["checked_at"] == NOW.isoformat()


def test_updates_turned_off_alerts_only_when_they_were_on_before() -> None:
    # Never on: the row says off, and nothing more.
    state, problems = _look({}, _facts(unattended=AUTO_OFF))
    assert problems == [] and state["auto"]["status"] == "off"
    # On at one look, off at the next: that is the problem.
    on, _ = _look({}, _facts())
    off, problems = _look(on, _facts(unattended=AUTO_OFF))
    assert problems == ["updates_off"] and off["alerted"] == ["updates_off"]
    # Still off: still true, and the job sees it was alerted already.
    again, problems = _look(off, _facts(unattended=AUTO_OFF))
    assert problems == ["updates_off"] and again["alerted"] == ["updates_off"]
    # Back on, then off again: a new start.
    back, problems = _look(again, _facts())
    assert problems == [] and back["alerted"] == []
    _, problems = _look(back, _facts(unattended=AUTO_OFF))
    assert problems == ["updates_off"]


def test_updates_off_after_verify_once_found_them_on() -> None:
    _, problems = _look({}, _facts(unattended=AUTO_OFF), auto_was_on=True)
    assert problems == ["updates_off"]


def test_updates_off_is_critical_and_the_rest_medium() -> None:
    _, problems = judge({}, _facts(unattended=AUTO_OFF), NOW, backup_hours=36, auto_was_on=True)
    assert [(p.kind, p.topic, p.severity) for p in problems] == [
        ("server_updates", "updates_off", "critical")
    ]
    old = {"backup": {"last_ok": _ago(hours=50)}}
    _, problems = judge({}, _facts(**old), NOW, backup_hours=36)
    assert [(p.kind, p.topic, p.severity) for p in problems] == [
        ("backup_stale", "backup_stale", "medium")
    ]


def test_updates_that_stopped_running() -> None:
    run = {"upgrade_ok_at": _ago(days=2, hours=23), "log": {}}
    assert _look({}, _facts(last_run=run))[1] == []
    run = {"upgrade_ok_at": _ago(days=4), "log": {"errors": 2}}
    state, problems = _look({}, _facts(last_run=run))
    assert problems == ["updates_stale"]
    assert state["last_run"]["stale"] is True and state["last_run"]["log_errors"] == 2
    # Off is its own problem, never "stale" as well; and no stamp at all isn't known to be stale.
    assert _look({}, _facts(last_run=run, unattended=AUTO_OFF))[1] == []
    never = {"upgrade_ok_at": None, "log": {}}
    state, problems = _look({}, _facts(last_run=never))
    assert problems == [] and state["last_run"]["at"] is None


def _waiting(*names: str) -> dict[str, Any]:
    rows = [{"name": n, "installed": "1", "candidate": "2"} for n in names]
    return {"readable": True, "source": "lists", "count": len(rows), "packages": rows, "held": 0}


def test_security_updates_alert_after_seven_days_of_waiting() -> None:
    first, problems = _look({}, _facts(pending=_waiting("openssl")))
    assert problems == []
    assert first["pending"]["count"] == 1 and first["pending"]["oldest_since"] == NOW.isoformat()
    later = NOW + timedelta(days=6)
    second, problems = _look(first, _facts(later, pending=_waiting("openssl", "curl")), later)
    assert problems == []
    assert second["pending"]["oldest_since"] == NOW.isoformat()  # openssl keeps its first day
    assert second["pending"]["waiting"]["curl"] == later.isoformat()
    much_later = NOW + timedelta(days=8)
    both = _facts(much_later, pending=_waiting("openssl", "curl"))
    third, problems = _look(second, both, much_later)
    assert problems == ["updates_waiting"] and third["alerted"] == ["updates_waiting"]
    # openssl got installed: curl has only waited two days, so the problem is over.
    fourth, problems = _look(third, _facts(much_later, pending=_waiting("curl")), much_later)
    assert problems == [] and fourth["alerted"] == []
    assert fourth["pending"]["oldest_since"] == later.isoformat()


def test_a_count_without_names_is_tracked_as_one_thing() -> None:
    count = {"readable": True, "source": "notifier", "count": 5, "held": 0}
    first, _ = _look({}, _facts(pending=count))
    assert first["pending"]["packages"] == []
    assert first["pending"]["waiting"] == {COUNT_ONLY: NOW.isoformat()}
    later = NOW + timedelta(days=8)
    _, problems = _look(first, _facts(later, pending=count), later)
    assert problems == ["updates_waiting"]


def test_a_system_that_cant_be_read_says_so_and_never_alerts() -> None:
    state, problems = _look({}, _facts(pending={"readable": False, "why": "rpm"}))
    assert problems == []
    assert state["pending"]["readable"] is False
    assert state["pending"]["why"].startswith("Can't read on this system")


def test_a_reboot_alerts_after_seven_days() -> None:
    needed = {"running": "6.8.0-45", "newest": "6.8.0-48", "reboot_needed": True}
    first, problems = _look({}, _facts(reboot=needed))
    assert problems == [] and first["reboot"]["since"] == NOW.isoformat()
    later = NOW + timedelta(days=8)
    second, problems = _look(first, _facts(later, reboot=needed), later)
    assert problems == ["reboot_waiting"] and second["reboot"]["since"] == NOW.isoformat()
    # The new kernel's initrd is older than the first look: that is when the wait began.
    dated = {**needed, "newest_since": _ago(days=20)}
    state, problems = _look({}, _facts(reboot=dated))
    assert problems == ["reboot_waiting"] and state["reboot"]["since"] == _ago(days=20)
    done, problems = _look(second, _facts(later), later)
    assert problems == [] and done["reboot"] == {"needed": False, "since": None}


def test_backup_too_old_follows_the_set_hours() -> None:
    old = {"backup": {"last_ok": _ago(hours=40)}}
    assert _look({}, _facts(**old), backup_hours=36)[1] == ["backup_old"]
    assert _look({}, _facts(**old), backup_hours=48)[1] == []
    state, problems = _look({}, _facts(**old), backup_hours=0)  # off
    assert problems == [] and state["backup"]["old"] is False


def test_a_box_that_never_had_a_backup_is_left_alone() -> None:
    none = {"backup": {"last_ok": None, "timer_enabled": False}}
    state, problems = _look({}, _facts(**none))
    assert problems == [] and state["backup"] == {
        "last_ok": None,
        "had": False,
        "old": False,
        "missing": False,
    }
    later = NOW + timedelta(days=30)
    again, problems = _look(state, _facts(later, **none), later)
    assert problems == [] and again["alerted"] == []


def test_a_backup_stamp_that_went_missing() -> None:
    none = {"backup": {"last_ok": None}}
    had, _ = _look({}, _facts())
    state, problems = _look(had, _facts(**none))
    assert problems == ["backup_missing"] and state["backup"]["missing"] is True
    # Or Verify once found backups on, before the watch ever looked.
    assert _look({}, _facts(**none), backup_was_on=True)[1] == ["backup_missing"]
    assert _look(had, _facts(**none), backup_hours=0)[1] == []


def test_a_part_that_couldnt_be_read_keeps_what_was_known() -> None:
    old = {"backup": {"last_ok": _ago(hours=40)}}
    first, problems = _look({}, _facts(**old))
    assert problems == ["backup_old"]
    broken = _facts(backup={"error": "OSError"}, pending={"error": "OSError"})
    second, problems = _look(first, broken)
    assert problems == []  # nothing new to say
    assert second["alerted"] == ["backup_old"]  # and no fresh alert when it reads again
    assert second["backup"]["last_ok"] == _ago(hours=40) and second["backup"]["unread"] is True
    third, problems = _look(second, _facts(**old))
    assert problems == ["backup_old"] and third["alerted"] == ["backup_old"]
    assert "unread" not in third["backup"]


def test_several_problems_at_once() -> None:
    on, _ = _look({}, _facts())
    facts = _facts(
        unattended=AUTO_OFF,
        backup={"last_ok": _ago(days=9)},
        reboot={"running": "1", "newest": "2", "reboot_needed": True, "newest_since": _ago(days=9)},
    )
    state, problems = _look(on, facts)
    assert problems == ["updates_off", "reboot_waiting", "backup_old"]
    assert state["alerted"] == ["backup_old", "reboot_waiting", "updates_off"]
