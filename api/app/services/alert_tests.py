"""The test alert: one plain message to every connected channel that gets alerts, sent by hand
("Send test alert" on the Alerts page, send_test_alert over MCP) or on a timer ("Send a test alert
every N days": off until an admin switches it on; an install that never saved it gets none). It
is sent once: if it arrives, it arrives. A channel it failed on says "error" in the alert's
delivery, as for any alert, and status() names those channels.
A test by hand is kind "test" and goes out at once. The timed one keeps the kind "drill" (TIMED,
from when it asked for a confirmation, so old rows and filters stay valid): it waits for a
channel's quiet hours and ignores its rate limit, app and kind filters and the daily cap
(app.services.channel_rules.decide). PagerDuty is left out: a test to every channel pages nobody
there (its own Test button in Integrations does). The first timed test waits FIRST_WAIT after the
newest channel was saved, so setting a channel up doesn't fire one. When the newest test to every
channel was made is kept as a setting (a test by hand starts the timer over), so the timer holds
after the retention cleanup removed the row.

Its words come from app.services.alert_texts (an admin can change them), so the newest test is
found by kind, not by title; an old drill's rows are left out by their old titles.
Uses: app.models (Alert), app.services (alerts, alert_texts, channel_rules, settings).
Used by: worker.housekeeping, app.routes (alert_chain, alerts), app.services (schedule_board,
alert_reach), app.mcptools.alerts.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Alert
from app.services import channel_rules
from app.services.alert_texts import render
from app.services.alerts import CHANNELS, DRILL, channels_saved_at, connected_channels, create_alert
from app.services.settings import get_setting, set_setting

TEST = "test"  # a test sent by hand
TIMED = DRILL  # a test sent on the timer
ENABLED = "test_alert_on"  # "on" is on; anything else (never saved) is off
DAYS = "test_alert_days"
LAST_AT = "test_alert_last_at"  # when the newest test to every channel was made (ISO)
DAY_CHOICES = (7, 14, 30, 90)
DEFAULT_DAYS = 30
FIRST_WAIT = timedelta(hours=24)
TITLE = "Test alert"  # the default words (app.services.alert_text_defaults)
MESSAGE = "If you can read this, alerts reach you."
# What the old drill (before the test alert) titled its rows, and its missed-drills report.
OLD_DRILL_TITLE = "Alert drill"
OLD_DRILL_REPORT = "The drills on %"
# pg_advisory_xact_lock key, so two workers can't both send the same timed test.
_LOCK = 0x5EC_D411


class TimerInvalid(ValueError):
    """Timer settings that can't be saved; says why."""


@dataclass
class Config:
    enabled: bool = False
    days: int = DEFAULT_DAYS

    def describe(self) -> str:
        return f"every {self.days} days" if self.enabled else "off"


def get_config(db: Session) -> Config:
    raw = get_setting(db, DAYS)
    days = int(raw) if raw.isdecimal() and int(raw) in DAY_CHOICES else DEFAULT_DAYS
    return Config(enabled=get_setting(db, ENABLED) == "on", days=days)


def save_config(db: Session, values: Mapping[str, Any]) -> tuple[Config, bool]:
    """Save the timer. Returns it and whether anything changed."""
    days = values.get("days", DEFAULT_DAYS)
    if isinstance(days, bool) or not isinstance(days, int) or days not in DAY_CHOICES:
        raise TimerInvalid(f"Days: pick one of {list(DAY_CHOICES)}.")
    new, old = Config(bool(values.get("enabled", False)), days), get_config(db)
    set_setting(db, ENABLED, "on" if new.enabled else "off")
    set_setting(db, DAYS, str(new.days))
    return new, new != old


def receiving(db: Session) -> list[str]:
    """The connected channels a test reaches: all but PagerDuty and a channel whose rule has no
    kind ticked (it is set to get nothing)."""
    connected = connected_channels(db)
    out = []
    for channel in CHANNELS:
        if channel == "pagerduty" or not connected[channel]:
            continue
        kinds = channel_rules.rule_of(db, channel).kinds
        if kinds is None or kinds:
            out.append(channel)
    return out


def last_test(db: Session) -> Alert | None:
    """The newest test alert, by hand or timed (old drill rows left out)."""
    return db.scalar(
        select(Alert)
        .where(
            Alert.kind.in_((TEST, TIMED)),
            Alert.title != OLD_DRILL_TITLE,
            Alert.title.not_like(OLD_DRILL_REPORT),
        )
        .order_by(Alert.id.desc())
        .limit(1)
    )


def last_at(db: Session) -> datetime | None:
    """When the newest test to every channel was made."""
    raw = get_setting(db, LAST_AT)
    try:
        return datetime.fromisoformat(raw) if raw else None
    except ValueError:
        return None


def failed_on(alert: Alert) -> list[str]:
    """The channels the alert failed on, in channel order."""
    delivery = alert.delivery or {}
    return [c for c in CHANNELS if str(delivery.get(c, "")).startswith("error")]


def next_at(db: Session, cfg: Config, now: datetime) -> datetime | None:
    """When the next timed test goes out; None while it is off or no channel would get it."""
    channels = receiving(db)
    if not cfg.enabled or not channels:
        return None
    last = last_at(db)
    if last is not None:
        return last + timedelta(days=cfg.days)
    saved = channels_saved_at(db, channels)
    return saved + FIRST_WAIT if saved is not None else now


def _make(db: Session, kind: str, by: str | None = None) -> Alert:
    """A test to every channel; `by` names the MCP token that asked for it."""
    title, message = render(db, kind, "mcp" if by else "", agent=by or "")
    alert = create_alert(db, kind, title, message)
    set_setting(db, LAST_AT, alert.at.isoformat())
    return alert


def queue_due_test(db: Session, now: datetime) -> bool:
    """Send the timed test when it is due (the worker loop calls this every 30 seconds). The
    alert is made in the same commit as its delivery job."""
    cfg = get_config(db)
    due = next_at(db, cfg, now)
    if due is None or now < due:
        return False
    db.execute(select(func.pg_advisory_xact_lock(_LOCK)))
    due = next_at(db, cfg, now)  # again, under the lock
    if due is None or now < due:
        db.commit()
        return False
    _make(db, TIMED)
    db.commit()
    return True


def send_now(db: Session, channel: str | None = None, by: str | None = None) -> Alert:
    """A test right now, through every connected channel or through `channel` only. One to
    every channel starts the timer over. `by` names the MCP token that sent it. The caller
    commits."""
    if channel is None:
        return _make(db, TEST, by)
    title, message = render(db, TEST, "mcp" if by else "", agent=by or "")
    return create_alert(db, TEST, title, message, only_channel=channel)


def _last_out(alert: Alert | None) -> dict[str, Any] | None:
    if alert is None:
        return None
    return {"id": alert.id, "at": alert.at, "failed": failed_on(alert)}


def status(db: Session, now: datetime) -> dict[str, Any]:
    """The timer and how the newest test went, for the dashboard and MCP. `channels` is empty
    when no channel would get a test."""
    cfg = get_config(db)
    return {
        "enabled": cfg.enabled,
        "days": cfg.days,
        "day_choices": list(DAY_CHOICES),
        "channels": receiving(db),
        "next_at": next_at(db, cfg, now),
        "last": _last_out(last_test(db)),
    }
