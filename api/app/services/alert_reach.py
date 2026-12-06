"""'Alert delivery' on Home: whether the way from "something goes wrong" to "a person reads it" is
whole. One line each for the alert channels (connected, and the last send worked), the timed test
alert (only while it is on), automatic security updates and backups on the box SecFlash runs on, the
restore test, critical alerts nobody opened and the site content watch. Each line has a state, a few
words, at most one time and where it is fixed. Nothing here is stored and nothing is a secret. The
lines are built by plain functions from what the other services report, so every state is tested
without a database; `reach` gathers that and `as_text` is the same for MCP.

Uses: app.models (Alert, Server), app.services (alerts, alert_tests, alert_followup, schedules,
server_watch, site_watch), core.cloud_mode.
Used by: app.routes.home, app.mcptools.alerts.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models import Alert, Server
from app.services import alert_followup, alert_tests, schedules, server_watch, site_watch
from app.services.alerts import CHANNELS, CHANNELS_LINK, channel_health, connected_channels
from core import cloud_mode

OK = "ok"
ATTENTION = "attention"
WAITING = "waiting"  # nothing wrong, nothing proven yet (a first look)
OFF = "off"  # not set up, or switched off
UNKNOWN = "unknown"  # can't be read on this system; nobody can fix that here

CHANNEL_NAME = {
    "email": "Email",
    "ntfy": "ntfy",
    "telegram": "Telegram",
    "webhook": "Webhook",
    "slack": "Slack",
    "discord": "Discord",
    "teams": "Teams",
    "matrix": "Matrix",
    "googlechat": "Google Chat",
    "pagerduty": "PagerDuty",
}
NOTIFICATIONS = "/settings/notifications"
SCHEDULES = "/monitoring/schedules"
ALERTS = "/alerts"
# A watch that hasn't looked for this many of its own gaps (and at least MIN_QUIET) has stopped.
MISSED_LOOKS = 4
MIN_QUIET = timedelta(hours=6)
# How many unopened critical alerts are read before the count stops.
_COUNT_CAP = 200


@dataclass(frozen=True)
class Line:
    id: str
    title: str
    state: str
    text: str
    # One time that belongs after the text, and how it reads there: "date" (14 Nov) or "ago"
    # (3 hours ago). The dashboard writes it in the reader's own time zone.
    at: datetime | None = None
    at_style: str | None = None
    # A closing sentence after the time.
    note: str = ""
    # Where it is fixed in the dashboard; empty when this person can't change it.
    href: str = ""


def _names(channels: list[str]) -> str:
    names = [CHANNEL_NAME.get(c, c) for c in channels]
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def stopped(last: datetime | None, every: timedelta, now: datetime) -> bool:
    """Whether a watch on a timer has gone quiet: no look for MISSED_LOOKS of its gaps."""
    return last is not None and now - last > max(every * MISSED_LOOKS, MIN_QUIET)


def channel_line(
    connected: Mapping[str, bool], health: Mapping[str, tuple[bool, datetime]], admin: bool
) -> Line:
    """At least one channel connected, and none whose newest send ended in an error."""
    title = "Alert channel"
    on = [c for c in CHANNELS if connected.get(c)]
    if not on:
        href = CHANNELS_LINK if admin else ""
        return Line("channel", title, OFF, "No alert channel is connected", href=href)
    failing = [c for c in on if c in health and not health[c][0]]
    if failing:
        since = min(health[c][1] for c in failing)
        verb = "has" if len(failing) == 1 else "have"
        note = "" if len(failing) < len(on) else "No other channel is connected."
        href = f"?integrations={failing[0]}" if admin else ""
        text = f"{_names(failing)} {verb} failed since"
        return Line("channel", title, ATTENTION, text, since, "date", note, href)
    sent = [health[c][1] for c in on if c in health]
    href = NOTIFICATIONS if admin else ""
    if not sent:
        text = f"{_names(on)} connected, nothing sent yet"
        return Line("channel", title, OK, text, href=href)
    text = f"{_names(on)} connected, last message sent"
    return Line("channel", title, OK, text, max(sent), "ago", href=href)


def test_line(test: Mapping[str, Any]) -> Line | None:
    """The timed test alert, only while it is on and a channel would get it: when the first one
    goes out, or when the last test went out and the channels it failed on."""
    if not test["enabled"] or not test["channels"]:
        return None
    title = "Test alert"
    last = test["last"]
    if last is None:
        return Line("test", title, OK, "First one goes out", test["next_at"], "date", href=ALERTS)
    if last["failed"]:
        text = f"Last one failed on {_names(last['failed'])}"
        return Line("test", title, ATTENTION, text, last["at"], "date", href=ALERTS)
    return Line("test", title, OK, "Last one sent", last["at"], "date", href=ALERTS)


def _row(server_id: int, protection: str) -> str:
    return f"/servers/{server_id}#protection-{protection}"


def updates_line(
    watch: Mapping[str, Any], every: timedelta | None, now: datetime, server_id: int
) -> Line:
    """Automatic security updates on the box SecFlash runs on, as the watch last saw them."""
    title = "Automatic security updates"
    href = _row(server_id, "auto_patches")
    if every is None:
        text = "Not watched: the updates and backup watch is off"
        return Line("updates", title, OFF, text, href=SCHEDULES)
    looked = watch.get("checked_at")
    if stopped(looked, every, now):
        return Line(
            "updates", title, ATTENTION, "The watch last looked", looked, "ago", "", SCHEDULES
        )
    updates = watch.get("updates")
    if not updates:
        if watch.get("error"):
            return Line("updates", title, ATTENTION, "The last look failed", href=href)
        return Line("updates", title, WAITING, "No look yet", href=href)
    if updates["auto"] == "off":
        return Line("updates", title, ATTENTION, "Off", href=href)
    if updates["auto"] != "on":
        return Line("updates", title, UNKNOWN, "Can't read on this system", href=href)
    ran = updates.get("last_run_at")
    if updates.get("last_run_stale"):
        if ran is None:
            return Line("updates", title, ATTENTION, "On, but no run is recorded", href=href)
        return Line("updates", title, ATTENTION, "On, but stopped: last ran", ran, "ago", "", href)
    if ran is None:
        return Line("updates", title, OK, "On, no run recorded yet", href=href)
    return Line("updates", title, OK, "On, last ran", ran, "ago", href=href)


def backup_line(
    watch: Mapping[str, Any], every: timedelta | None, now: datetime, server_id: int
) -> Line:
    """The age of the last good backup against the alert setting; none recorded: not set up."""
    title = "Backups"
    href = _row(server_id, "backups")
    backup = watch["backup"]
    if not backup["known"]:
        return Line("backup", title, OFF, "No backup is set up", href=href)
    if every is None:
        text = "Not watched: the updates and backup watch is off"
        return Line("backup", title, OFF, text, href=SCHEDULES)
    last = backup.get("last_ok")
    if backup.get("missing") or last is None:
        text = "The record of the last good backup is gone"
        return Line("backup", title, ATTENTION, text, href=href)
    hours = int(backup.get("alert_hours") or 0)
    words = server_watch.HOURS_LABEL.get(hours, f"{hours} hours")
    if backup.get("old") or (hours and now - last > timedelta(hours=hours)):
        note = f"Older than {words}." if hours else ""
        return Line("backup", title, ATTENTION, "Last good backup", last, "ago", note, href)
    note = "" if hours else "The backup alert is off."
    return Line("backup", title, OK, "Last good backup", last, "ago", note, href)


def restore_line(watch: Mapping[str, Any], server_id: int) -> Line | None:
    """The last restore test someone ran by hand. Only while there are backups to restore."""
    if not watch["backup"]["known"]:
        return None
    title = "Restore test"
    href = _row(server_id, "backups")
    test = watch.get("restore_test")
    if not test or not test.get("at"):
        return Line("restore", title, OFF, "No restore test yet", href=href)
    return Line("restore", title, OK, "Last restore test", test["at"], "date", href=href)


def unopened_line(count: int) -> Line:
    title = "Unopened critical alerts"
    if count == 0:
        return Line("unopened", title, OK, "None", href=ALERTS)
    more = "+" if count >= _COUNT_CAP else ""
    what = "critical alert" if count == 1 else "critical alerts"
    text = f"{count}{more} {what} nobody has opened"
    return Line("unopened", title, ATTENTION, text, href=ALERTS)


def site_line(every: timedelta | None, last: datetime | None, apps: int, now: datetime) -> Line:
    title = "Site content watch"
    if every is None:
        return Line("site_watch", title, OFF, "Off", href=SCHEDULES)
    if apps == 0:
        return Line("site_watch", title, OK, "On, no website app to watch yet", href=SCHEDULES)
    if last is None:
        return Line("site_watch", title, WAITING, "On, no look yet", href=SCHEDULES)
    if stopped(last, every, now):
        text = "On, but the last look was"
        return Line("site_watch", title, ATTENTION, text, last, "ago", "", SCHEDULES)
    return Line("site_watch", title, OK, "On, last look", last, "ago", href=SCHEDULES)


def unopened_critical(db: Session) -> int:
    """Critical alerts for everyone that no person has opened and whose issues are still open
    with nobody on them: the same alerts that are sent again (alert_followup.can_repeat,
    handled), whether or not a message ever went out. An alert that never went out (from before
    "looked at" existed, or every channel failed) also counts as opened once it was marked
    seen."""
    rows = db.scalars(
        select(Alert)
        .where(
            Alert.severity == "critical",
            Alert.user_id.is_(None),
            Alert.kind.not_in(alert_followup.NO_REPEAT),
            Alert.looked_at.is_(None),
            or_(Alert.sent_at.is_not(None), Alert.seen_at.is_(None)),
        )
        .order_by(Alert.id.desc())
        .limit(_COUNT_CAP)
    )
    return sum(1 for alert in rows if not alert_followup.handled(db, alert))


def _local(db: Session) -> Server | None:
    """The box SecFlash runs on; none in the hosted version (that box is ours)."""
    if not cloud_mode.host_checks_allowed():
        return None
    return db.scalar(select(Server).where(Server.is_local.is_(True)))


def lines(db: Session, admin: bool, now: datetime) -> list[Line]:
    out = [channel_line(connected_channels(db), channel_health(db), admin)]
    test = test_line(alert_tests.status(db, now))
    if test is not None:
        out.append(test)
    box = _local(db)
    watch = server_watch.overview(db, box) if box is not None else None
    if box is not None and watch is not None:
        every = schedules.every(db, schedules.SERVER_WATCH)
        out.append(updates_line(watch, every, now, box.id))
        out.append(backup_line(watch, every, now, box.id))
        restore = restore_line(watch, box.id)
        if restore is not None:
            out.append(restore)
    out.append(unopened_line(unopened_critical(db)))
    watched = db.scalar(select(func.count()).select_from(site_watch.watched().subquery())) or 0
    out.append(
        site_line(
            schedules.every(db, schedules.SITE_WATCH), site_watch.last_look(db), int(watched), now
        )
    )
    return out


def all_ok(found: list[Line]) -> bool:
    """Every line is fine. "Can't read on this system" doesn't count against it: nothing on this
    box can change that."""
    return all(line.state in (OK, UNKNOWN) for line in found)


def headline(found: list[Line]) -> str:
    """The one line the block shrinks to when everything is fine."""
    ids = {line.id for line in found}
    if "updates" in ids and "backup" in ids:
        return "Alerts reach you, updates and backups are on."
    return "Alerts reach you."


def reach(db: Session, admin: bool, now: datetime) -> dict[str, Any]:
    found = lines(db, admin, now)
    return {"all_ok": all_ok(found), "headline": headline(found), "lines": found}


def as_text(db: Session, now: datetime) -> dict[str, Any]:
    """The same for MCP: each line as one sentence, times as ISO text, no dashboard links."""
    found = lines(db, False, now)
    out = []
    for line in found:
        parts = [line.text, line.at.isoformat() if line.at else "", line.note]
        out.append(
            {
                "id": line.id,
                "what": line.title,
                "state": line.state,
                "text": " ".join(p for p in parts if p),
            }
        )
    return {
        "all_ok": all_ok(found),
        "lines": out,
        "note": "Whether a problem would reach a person. States: ok, attention, waiting "
        "(nothing wrong, not proven yet), off (not set up or switched off), unknown (can't be "
        "read on this system). Read-only; fixed in the SecFlash dashboard.",
    }
