"""What the Schedules page shows: every timed thing with how often it runs now, its last and next
run, and what can be picked. Reports, audits, the weekly digest and the alert follow-ups (the
timed test alert, the repeat of an unopened critical alert, the reminder for an open issue) keep
their own storage, so here they are read-only rows with a link to where they're set.
Attack-style checks
are one row each, manual only, with nothing to pick.

Uses: app.models (App, CloudCheck, Server, ThreatFeed), app.services (alert_tests,
alert_followup, detections, digest, drift, schedules, server_audits, server_watch,
settings, site_watch), core.checks, core.schedules, core.uptime, worker.jobs.cloud (PROVIDERS).
Used by: app.routes.schedules.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CloudCheck, Server, ThreatFeed
from app.services import (
    alert_followup,
    alert_tests,
    detections,
    digest,
    drift,
    schedules,
    server_watch,
    site_watch,
)
from app.services.repo_hosts import TOKEN_SETTING
from app.services.schedules import Timer
from app.services.server_audits import latest_audit_at
from app.services.settings import is_set
from core import uptime
from core.checks import CHECKS
from core.schedules import every_words, schedule_name
from worker.jobs.cloud import PROVIDERS

SYNC_ROW = "sync"  # worker.jobs.threats.run's own row in threat_feeds
QUIET_HOURS = (
    "Quiet hours only hold back alerts, per channel under Settings, Notifications. Checks keep "
    "running on these timers."
)
MANUAL_WHY = (
    "Sends real attacks or heavy traffic, so a person starts it each time. It can't be scheduled."
)
PAUSED = "Paused: nothing is checked."
NO_RELEASE = "No new release has come in yet."


def _options(
    choices: tuple[int, ...], floor: int, top: int, now: int, off: bool
) -> list[dict[str, Any]]:
    """The picker's choices inside the limits, plus the value in use if it isn't one of them (set
    over the API), so opening the page never changes it. Off comes last."""
    values = {c for c in choices if floor <= c <= top} | {now}
    ordered = sorted(values - {0}) + ([0] if off else [])
    return [{"minutes": v, "label": every_words(v)} for v in ordered]


def _last_run(db: Session, timer: Timer) -> tuple[datetime | None, str]:
    """When it last ran, and a note when it can't run yet."""
    if timer.key == schedules.HEALTH:
        box = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
        if box is None or box.health_at is None:
            return None, "No reading yet. It starts once the inside checks are on."
        return box.health_at, ""
    if timer.key == schedules.HOST_WATCH:
        last = detections.last_look(db)
        return last, "" if last else "No look yet. It starts once the inside checks are on."
    if timer.key == schedules.SERVER_WATCH:
        last = server_watch.last_look(db)
        return last, "" if last else "No look yet. It starts once the inside checks are on."
    if timer.key == schedules.THREATS:
        row = db.get(ThreatFeed, SYNC_ROW)
        return (row.checked_at if row else None), ""
    if timer.key == schedules.DRIFT:
        return drift.last_look(db), ""
    if timer.key == schedules.SITE_WATCH:
        return site_watch.last_look(db), ""
    if timer.key == schedules.COMMIT_POLL:
        hosts = any(is_set(db, key) for key in TOKEN_SETTING.values())
        note = "" if hosts else "Needs a repo host connected (GitHub, GitLab or Bitbucket)."
        return schedules.last_commit_poll(db), note
    if timer.key == schedules.LATEST:
        return schedules.last_latest_check(db), ""
    if timer.key == schedules.NUCLEI_NEW:
        last, release = schedules.last_nuclei_new(db)
        return last, f"Last release tested: {release}." if release else NO_RELEASE
    provider = timer.key.removeprefix("cloud_")
    if not is_set(db, PROVIDERS[provider].secret):
        return None, "Not connected."
    check = db.get(CloudCheck, provider)
    return (check.checked_at if check else None), ""


def _check_row(db: Session, timer: Timer) -> dict[str, Any]:
    now = schedules.minutes(db, timer.key)
    last, note = _last_run(db, timer)
    return {
        "key": timer.key,
        "group": timer.group,
        "label": timer.label,
        "what": timer.what,
        "minutes": now,
        "default_minutes": timer.default,
        "min_minutes": timer.minimum,
        "max_minutes": timer.maximum,
        "can_turn_off": timer.can_turn_off,
        "off_note": timer.off_note,
        "every": every_words(now),
        "last_at": last,
        "next_at": last + timedelta(minutes=now) if last and now and not note else None,
        "note": note,
        "options": _options(timer.choices, timer.minimum, timer.maximum, now, timer.can_turn_off),
    }


def _uptime_row(kind: str, row: App | Server, href: str, note: str = "") -> dict[str, Any]:
    now = uptime.effective(row.uptime_minutes)
    return {
        "kind": kind,
        "id": row.id,
        "name": row.name,
        "host": row.host,
        "minutes": now,
        "default_minutes": uptime.DEFAULT_MINUTES,
        "min_minutes": uptime.MIN_MINUTES,
        "max_minutes": uptime.MAX_MINUTES,
        "every": uptime.check_every(now),
        "note": note,
        "href": href,
        "options": uptime.options(now),
    }


def _uptime_rows(apps: list[App], servers: list[Server]) -> list[dict[str, Any]]:
    rows = [
        _uptime_row("app", a, f"/apps/{a.id}/uptime", PAUSED if a.status == "paused" else "")
        for a in apps
        if a.host  # a repo-only app has no address to watch
    ]
    rows += [
        _uptime_row("server", s, f"/servers/{s.id}")
        for s in servers
        if not s.is_local  # when that box is down, so is Gatus
    ]
    return rows


def _report_row(
    kind: str, row: App | Server, last: datetime | None, href: str, paused: bool = False
) -> dict[str, Any]:
    hours = row.schedule_hours
    note = ""
    if paused:
        note = PAUSED
    elif hours > 0 and last is None:
        note = "Waits for the first one, started by a person."
    return {
        "kind": kind,
        "id": row.id,
        "name": row.name,
        "every": schedule_name(hours),
        "last_at": last,
        "next_at": last + timedelta(hours=hours) if last and hours > 0 and not paused else None,
        "note": note,
        "href": href,
    }


def _report_rows(db: Session, apps: list[App], servers: list[Server]) -> list[dict[str, Any]]:
    rows = [
        _report_row("app", a, a.last_scan_at, f"/apps/{a.id}/settings", a.status == "paused")
        for a in apps
    ]
    rows += [
        _report_row("server", s, latest_audit_at(db, s.id), f"/servers/{s.id}") for s in servers
    ]
    return rows


def _digest_row(db: Session) -> dict[str, Any]:
    cfg = digest.get_config(db)
    next_at = digest.status(db, datetime.now(UTC))["next_at"]
    return {
        "every": f"weekly, {digest.DAYS[cfg.day]} at {cfg.hour:02d}:00" if next_at else "off",
        "next_at": next_at,
        "href": "/settings/notifications",
    }


def _follow_up_rows(db: Session) -> list[dict[str, Any]]:
    """The timed test alert (only while a channel would get it), the repeat and the reminder."""
    href = "/settings/notifications"
    test = alert_tests.status(db, datetime.now(UTC))
    follow = alert_followup.status(db)
    hours, days = follow["repeat_hours"], follow["reminder_days"]
    rows: list[dict[str, Any]] = []
    if test["channels"]:
        rows.append(
            {
                "key": "test",
                "name": "Test alert",
                "every": f"every {test['days']} days" if test["enabled"] else "off",
                "last_at": test["last"]["at"] if test["last"] else None,
                "next_at": test["next_at"],
                "href": "/alerts",  # its switch is at the top of the Alerts page
            }
        )
    rows.append(
        {
            "key": "repeat",
            "name": "Unopened critical alert, sent again",
            "every": f"after {alert_followup.hours_words(hours)}, then {hours * 2} and {hours * 4}"
            if hours
            else "off",
            "last_at": follow["last_repeat_at"],
            "next_at": None,
        }
    )
    rows.append(
        {
            "key": "reminder",
            "name": "Reminder for an open critical issue",
            "every": f"every {alert_followup.days_words(days)} it stays open" if days else "off",
            "last_at": follow["last_reminder_at"],
            "next_at": None,
            "href": "/alerts",  # its switch is at the top of the Alerts page
        }
    )
    return [{"href": href, **row} for row in rows]


def board(db: Session) -> dict[str, Any]:
    apps = list(
        db.scalars(
            select(App)
            .where(App.status.in_(("active", "paused")), App.parent_id.is_(None))
            .order_by(App.name)
        )
    )
    servers = list(db.scalars(select(Server).order_by(Server.is_local.desc(), Server.name)))
    return {
        "checks": [_check_row(db, t) for t in schedules.TIMERS.values()],
        "uptime": _uptime_rows(apps, servers),
        "reports": _report_rows(db, apps, servers),
        "digest": _digest_row(db),
        "follow_ups": _follow_up_rows(db),
        "manual": [
            {"kind": c.kind, "label": c.label, "why": MANUAL_WHY}
            for c in CHECKS.values()
            if c.attack
        ],
        "quiet_hours": QUIET_HOURS,
    }
