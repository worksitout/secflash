"""What happens to an alert nobody dealt with. Two follow-ups, each with its own setting (admins)
kept in the settings table:
- A critical alert nobody looked at is sent again: after N hours (default 4, 0 is off), then
  after twice and four times that, REPEAT_MAX times at most, to the channels it went to plus
  one picked second channel. "Looked at" is app.services.alert_confirm (opened in the dashboard,
  or its issue opened), or every issue it is about being
  closed, hidden or assigned. The worker loop queues one alert_repeat job per alert that is due.
  Set under Settings → Notifications.
- A critical issue that stays open and untouched gets a reminder alert after N days (off until an
  admin switches it on at the top of the Alerts page) from the last message about it, then every
  N days, REMINDER_MAX times at most, one alert per app. A reminder is an ordinary alert:
  channel rules, quiet hours, the rate limit and muting apply.
Alerts from before this existed have no sent_at, so neither follow-up touches them.

Uses: app.models (Alert, App, Finding, FindingEvent, FindingNote, IssueReminder, Job),
app.services (alerts, alert_mute, alert_texts, channel_rules, settings), worker.queue.
Used by: worker.main, worker.housekeeping, worker.jobs.followup,
app.services (alert_confirm, schedule_board), app.routes.alert_chain, app.mcptools.alerts.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Alert, App, Finding, FindingEvent, FindingNote, IssueReminder, Job
from app.services import alert_mute, channel_rules
from app.services.alert_texts import DEFAULTS, Texts, texts
from app.services.alerts import (
    CHANNELS,
    DRILL,
    REMINDER,
    connected_channels,
    create_alert,
    urgent,
)
from app.services.settings import get_setting, set_setting

REPEAT_KIND = "alert_repeat"  # the job that sends one alert again
REPEAT_HOURS = "alert_repeat_hours"
REPEAT_CHANNEL = "alert_repeat_channel"
REMINDER_DAYS = "issue_reminder_days"
REPEAT_CHOICES = (1, 4, 12, 24)
REMINDER_CHOICES = (3, 5, 7, 14)
DEFAULT_REPEAT_HOURS = 4
# Off: an install that never saved this gets no reminders. The Alerts page switch picks 7 when
# it is first turned on.
DEFAULT_REMINDER_DAYS = 0
# An alert is sent again at most this often; the wait doubles each time (4, 8, 16 hours).
REPEAT_MAX = 3
# An issue gets at most this many reminders in a row.
REMINDER_MAX = 4
# The top severity only. There is no "high": the next one down is medium, which is most issues.
REMINDER_SEVERITIES = ("critical",)
# Never sent again: a test (by hand or timed), a reminder (it has its own timing) and good news.
NO_REPEAT = frozenset({"test", DRILL, REMINDER, "app_up", "server_up"})
# PagerDuty keeps asking by itself until someone answers, so an alert that paged isn't sent
# there again. Picked as the second channel, a repeat pages when the first message didn't.
_PAGED = ("sent", "resolving", "resolved")
# pg_advisory_xact_lock key, so two workers can't both make the same reminders.
_LOCK = 0x5EC_F011


class FollowUpInvalid(ValueError):
    """Follow-up settings that can't be saved; the message says why in plain words."""


@dataclass
class Config:
    repeat_hours: int = DEFAULT_REPEAT_HOURS  # 0: never send again
    repeat_channel: str | None = None
    reminder_days: int = DEFAULT_REMINDER_DAYS  # 0: no reminders

    def describe(self) -> str:
        again = f"again after {hours_words(self.repeat_hours)}" if self.repeat_hours else "off"
        also = f" (also to {self.repeat_channel})" if self.repeat_channel else ""
        remind = f"after {days_words(self.reminder_days)}" if self.reminder_days else "off"
        return f"unopened critical alerts: {again}{also}; open issue reminders: {remind}"


def hours_words(n: int) -> str:
    return f"{n} hour{'s' if n != 1 else ''}"


def days_words(n: int) -> str:
    return f"{n} day{'s' if n != 1 else ''}"


def ago_words(gap: timedelta) -> str:
    """How long ago, in the biggest unit that fits: "35 minutes", "4 hours", "2 days"."""
    minutes = max(1, int(gap.total_seconds() // 60))
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    if minutes < 48 * 60:
        return hours_words(minutes // 60)
    return days_words(minutes // (24 * 60))


def _number(db: Session, key: str, default: int, choices: tuple[int, ...]) -> int:
    raw = get_setting(db, key)
    return int(raw) if raw.isdecimal() and int(raw) in (0, *choices) else default


def get_config(db: Session) -> Config:
    channel = get_setting(db, REPEAT_CHANNEL)
    return Config(
        repeat_hours=_number(db, REPEAT_HOURS, DEFAULT_REPEAT_HOURS, REPEAT_CHOICES),
        repeat_channel=channel if channel in CHANNELS else None,
        reminder_days=_number(db, REMINDER_DAYS, DEFAULT_REMINDER_DAYS, REMINDER_CHOICES),
    )


def _picked(value: Any, choices: tuple[int, ...], what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value not in (0, *choices):
        raise FollowUpInvalid(f"{what}: pick 0 (off) or one of {list(choices)}.")
    return value


def check(values: Mapping[str, Any]) -> Config:
    """A full set of follow-up settings, checked (FollowUpInvalid says what's wrong)."""
    channel = values.get("repeat_channel") or None
    if channel is not None and channel not in CHANNELS:
        raise FollowUpInvalid(f"Unknown channel {channel!r}. Pick from {list(CHANNELS)}.")
    return Config(
        repeat_hours=_picked(
            values.get("repeat_hours", DEFAULT_REPEAT_HOURS), REPEAT_CHOICES, "Hours"
        ),
        repeat_channel=channel,
        reminder_days=_picked(
            values.get("reminder_days", DEFAULT_REMINDER_DAYS), REMINDER_CHOICES, "Days"
        ),
    )


def save_config(db: Session, values: Mapping[str, Any]) -> tuple[Config, bool]:
    """Save the follow-up settings. Returns them and whether anything changed."""
    new, old = check(values), get_config(db)
    set_setting(db, REPEAT_HOURS, str(new.repeat_hours))
    set_setting(db, REPEAT_CHANNEL, new.repeat_channel or "")
    set_setting(db, REMINDER_DAYS, str(new.reminder_days))
    return new, asdict(new) != asdict(old)


# --- a critical alert nobody looked at ---------------------------------------------------------


def can_repeat(alert: Alert) -> bool:
    """Whether this is the kind of alert that is sent again when nobody looks."""
    return alert.severity == "critical" and alert.user_id is None and alert.kind not in NO_REPEAT


def repeat_gap(hours: int, resends: int) -> timedelta:
    """The wait before the next repeat: N hours, then twice, then four times that."""
    return timedelta(hours=hours * 2**resends)


def next_repeat_at(alert: Alert, hours: int) -> datetime | None:
    """When the alert should go out again, or None when it never will (off, not critical, never
    sent, looked at, or sent again REPEAT_MAX times already)."""
    resends = alert.resends or 0
    if hours <= 0 or not can_repeat(alert) or alert.sent_at is None:
        return None
    if alert.looked_at is not None or resends >= REPEAT_MAX:
        return None
    return (alert.resent_at or alert.sent_at) + repeat_gap(hours, resends)


def handled(db: Session, alert: Alert) -> bool:
    """Whether its issues are dealt with: none of them is still open with nobody on it (fixed,
    ignored, snoozed, marked expected, assigned or gone). An alert about no issue never is."""
    ids = list(alert.finding_ids or []) or ([alert.finding_id] if alert.finding_id else [])
    if not ids:
        return False
    waiting = db.scalar(
        select(func.count())
        .select_from(Finding)
        .where(Finding.id.in_(ids), Finding.status == "open", Finding.assignee_id.is_(None))
    )
    return not waiting


def repeat_targets(db: Session, alert: Alert, cfg: Config, now: datetime) -> list[str]:
    """The channels a repeat goes to right now: those the alert was sent on, plus the picked
    second channel, minus what is disconnected. Quiet hours hold a repeat back unless the
    alert itself went out through them; a muted app's alerts aren't sent again."""
    app = db.get(App, alert.app_id) if alert.app_id is not None else None
    if alert_mute.mutes(app, alert.kind, now):
        return []
    delivery = alert.delivery or {}
    picked = [c for c in CHANNELS if c != "pagerduty" and delivery.get(c) == "sent"]
    second = cfg.repeat_channel
    if second and second not in picked and delivery.get(second) not in _PAGED:
        picked.append(second)
    connected = connected_channels(db)
    loud = urgent(alert.kind, alert.severity)
    return [
        c
        for c in CHANNELS
        if c in picked
        and connected[c]
        and (loud or channel_rules.quiet_until(channel_rules.rule_of(db, c), now) is None)
    ]


def repeat_due(db: Session, alert: Alert, cfg: Config, now: datetime) -> bool:
    at = next_repeat_at(alert, cfg.repeat_hours)
    return at is not None and now >= at and not handled(db, alert)


def queue_due_repeats(db: Session, now: datetime) -> int:
    """Queue a repeat for each critical alert that is due and has a channel open now (the
    worker loop calls this every 30 seconds). Returns how many were queued."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    cfg = get_config(db)
    if not cfg.repeat_hours:
        return 0
    # Everything a repeat can still be due for: the last one comes 7 times N after the first
    # message, plus a night of quiet hours.
    since = now - repeat_gap(cfg.repeat_hours, REPEAT_MAX) - timedelta(hours=24)
    rows = db.scalars(
        select(Alert).where(
            Alert.severity == "critical",
            Alert.user_id.is_(None),
            Alert.looked_at.is_(None),
            Alert.sent_at >= since,
            Alert.resends < REPEAT_MAX,
            Alert.kind.not_in(NO_REPEAT),
        )
    )
    queued = 0
    for alert in rows:
        if not repeat_due(db, alert, cfg, now) or not repeat_targets(db, alert, cfg, now):
            continue
        open_job = db.scalar(
            select(Job.id)
            .where(
                Job.kind == REPEAT_KIND,
                Job.status.in_(["queued", "running"]),
                Job.payload["alert_id"].as_integer() == alert.id,
            )
            .limit(1)
        )
        if open_job is None:
            enqueue(db, REPEAT_KIND, {"alert_id": alert.id}, max_attempts=3)
            queued += 1
    db.commit()
    return queued


def last_repeat(db: Session) -> datetime | None:
    return db.scalar(select(func.max(Alert.resent_at)))


# --- an issue that stays open ------------------------------------------------------------------


def _latest(db: Session, column: Any, at: Any, ids: list[int]) -> dict[int, datetime]:
    rows = db.execute(select(column, func.max(at)).where(column.in_(ids)).group_by(column))
    return {int(i): when for i, when in rows}


def _alerted_at(db: Session, findings: list[Finding]) -> dict[int, datetime]:
    """When the newest message about each issue went out (reminders left out)."""
    wanted = {f.id for f in findings}
    rows = db.execute(
        select(Alert.finding_id, Alert.finding_ids, Alert.sent_at).where(
            Alert.app_id.in_({f.app_id for f in findings}),
            Alert.sent_at.is_not(None),
            Alert.user_id.is_(None),
            Alert.kind != REMINDER,
        )
    )
    out: dict[int, datetime] = {}
    for one, many, sent in rows:
        if sent is None:
            continue
        for i in wanted.intersection([one, *(many or [])]):
            out[i] = max(out.get(i, sent), sent)
    return out


def reminder_base(
    alerted: datetime,
    touched: datetime | None,
    reminded: datetime | None,
    count: int,
) -> tuple[datetime, int]:
    """Where the wait for the next reminder starts, and how many reminders count so far. A
    newer message about the issue (it came back) starts the count over."""
    if reminded is None or reminded < alerted:
        reminded, count = None, 0
    return max(t for t in (alerted, touched, reminded) if t is not None), count


@dataclass
class Due:
    """An issue due a reminder: the days since its alert, and its reminders so far."""

    finding: Finding
    days: int
    count: int


def due_reminders(db: Session, days: int, now: datetime) -> dict[int, list[Due]]:
    """Per app, the open critical issues due a reminder.
    Never an issue that is snoozed, ignored, marked expected or marked fixed (none of those is
    "open"), nor one whose alert never went out, nor a paused app's or a preview's."""
    if days <= 0:
        return {}
    findings = list(
        db.scalars(
            select(Finding)
            .join(App, App.id == Finding.app_id)
            .where(
                Finding.status == "open",
                Finding.severity.in_(REMINDER_SEVERITIES),
                Finding.first_seen <= now - timedelta(days=days),
                App.status == "active",
                App.parent_id.is_(None),
            )
            .order_by(Finding.id)
        )
    )
    if not findings:
        return {}
    ids = [f.id for f in findings]
    alerted = _alerted_at(db, findings)
    events = _latest(db, FindingEvent.finding_id, FindingEvent.at, ids)
    notes = _latest(db, FindingNote.finding_id, FindingNote.at, ids)
    reminders = {r.finding_id: r for r in db.scalars(select(IssueReminder))}
    out: dict[int, list[Due]] = {}
    for f in findings:
        if f.id not in alerted:
            continue
        touched = max((t for t in (events.get(f.id), notes.get(f.id)) if t), default=None)
        row = reminders.get(f.id)
        base, count = reminder_base(
            alerted[f.id], touched, row.last_at if row else None, row.count if row else 0
        )
        if count < REMINDER_MAX and now >= base + timedelta(days=days):
            out.setdefault(f.app_id, []).append(Due(f, (now - alerted[f.id]).days, count))
    return out


def reminder_text(
    app_name: str, items: list[tuple[str, int]], words: Texts = DEFAULTS
) -> tuple[str, str]:
    """Title and message of one app's reminder, from (issue title, days open) pairs."""
    if len(items) == 1:
        title, days = items[0]
        return words.render(REMINDER, "one", days=days_words(days), issue=title, app=app_name)
    lines = [f"{title} ({days_words(days)})" for title, days in items[:5]]
    if len(items) > 5:
        lines.append(f"and {len(items) - 5} more")
    return words.render(REMINDER, "many", app=app_name, count=len(items), issues="; ".join(lines))


def queue_due_reminders(db: Session, now: datetime) -> int:
    """Make one reminder alert per app with issues due (the worker loop calls this every 30
    seconds). The count is stored in the same commit, so a restart never reminds twice."""
    cfg = get_config(db)
    if not due_reminders(db, cfg.reminder_days, now):
        return 0
    db.execute(select(func.pg_advisory_xact_lock(_LOCK)))
    due = due_reminders(db, cfg.reminder_days, now)  # again, under the lock
    known = {r.finding_id: r for r in db.scalars(select(IssueReminder))}
    words = texts(db)
    for app_id, items in due.items():
        app = db.get(App, app_id)
        if app is None:
            continue
        title, message = reminder_text(app.name, [(d.finding.title, d.days) for d in items], words)
        found = [d.finding for d in items]
        create_alert(
            db,
            REMINDER,
            title,
            message,
            app=app,
            finding=found[0],
            also=found[1:],
            severity="critical",
        )
        for d in items:
            row = known.get(d.finding.id)
            if row is None:
                db.add(IssueReminder(finding_id=d.finding.id, count=d.count + 1, last_at=now))
            else:
                row.count, row.last_at = d.count + 1, now
    db.commit()
    return len(due)


def last_reminder(db: Session) -> datetime | None:
    return db.scalar(select(func.max(IssueReminder.last_at)))


def status(db: Session) -> dict[str, Any]:
    """The follow-up settings with what can be picked, for the dashboard and MCP."""
    return {
        **asdict(get_config(db)),
        "repeat_choices": list(REPEAT_CHOICES),
        "repeat_max": REPEAT_MAX,
        "reminder_choices": list(REMINDER_CHOICES),
        "reminder_max": REMINDER_MAX,
        "last_repeat_at": last_repeat(db),
        "last_reminder_at": last_reminder(db),
    }
