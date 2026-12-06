"""Per-channel alert rules: which apps, kinds and severities each alert channel (email, ntfy,
Telegram, webhook) gets, its quiet hours and its rate limit, and the decision for one alert on one
channel: send now, skip (the rule doesn't want it) or hold (quiet hours or the rate limit; the
worker sends a channel's held alerts as one bundle once the channel may send again). No rule row
is the default and matches how alerts worked before rules: every app, every kind that is on, any
severity, no quiet hours, no limit. Site down, server down and a critical detection are the
exceptions: they are always sent right away.
A channel also sends at most DAILY_CAP alerts of one kind a day: the rest of that kind are held
with the reason "cap" and go out as one closing summary when the day ends.
Alerts about a preview app are skipped unless the channel's rule picks that preview by name.
An app whose alerts are muted (app.services.alert_mute) is skipped on every channel, before any
rule, as "muted"; App down still goes out unless the mute covers it.
Two kinds have no switch to pick: the timed test alert (app.services.alert_tests) goes to every
channel that gets anything, waiting only for quiet hours; a reminder for an open issue
(app.services.alert_followup) follows the rule in everything but the picked kinds.

Uses: app.models (Alert, AlertHold, App, ChannelRule, Job), app.services (alerts, alert_mute),
worker.queue.
Used by: worker.jobs.deliver, worker.main, worker.housekeeping, app.routes.alert_rules,
app.mcptools.alert_rules.
"""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import ColumnElement, delete, func, or_, select
from sqlalchemy.orm import Session

from app.models import Alert, AlertHold, App, ChannelRule, Job
from app.services import alert_mute
from app.services.alerts import ALL_KINDS, CHANNELS, DRILL, REMINDER, urgent

# ALWAYS_NOW, URGENT_DETECTION and URGENT_HIJACK (app.services.alerts) go out at once. The
# dashboard and MCP show this exception next to the rule.
ALWAYS_NOW_TEXT = (
    "Site down, server down and critical detections (a new SSH key, an account with root's user "
    "ID, changed sudo rules, a preloaded library, a root login from a new address, a login after "
    "many failed tries) and critical signs of a hijacked site (a form that sends passwords to "
    "another site, the address on a list of malware addresses, a defaced or phishing page) are "
    "always sent right away, even in quiet hours, over the rate limit or over the daily cap."
)
# Messages one channel sends per alert kind per day (the server's time zone). The rest of that
# kind wait for the day's closing summary: one message, "and 40 more".
DAILY_CAP = 10
CAP = "cap"
CAP_TEXT = (
    f"Each channel sends at most {DAILY_CAP} alerts of one kind a day. The rest of that kind "
    "go out as one summary when the day ends."
)
# The severity floors a channel can pick; None is any severity.
FLOORS = ("medium", "critical")
_RANK = {"critical": 3, "medium": 2, "info": 1, "ok": 0}
MAX_RATE_MINUTES = 1440
BUNDLE_JOB = "deliver_bundle"
FIELDS = (
    "all_apps",
    "app_ids",
    "kinds",
    "min_severity",
    "quiet_start",
    "quiet_end",
    "quiet_tz",
    "rate_minutes",
)
_HM = re.compile(r"([01]\d|2[0-3]):[0-5]\d")


class RuleInvalid(ValueError):
    """A rule that can't be saved; the message says why in plain words."""


@dataclass(frozen=True)
class Decision:
    """What to do with one alert on one channel. action: "send", "skip" or "hold"; for a hold,
    why ("quiet", "rate" or "cap") and when it should go out."""

    action: str
    reason: str = ""
    release_at: datetime | None = None


SEND = Decision("send")
SKIP = Decision("skip")
MUTED = Decision("skip", "muted")


def server_tz_name() -> str:
    """The server's time zone: the TZ environment variable when it names a real zone, else UTC
    (SecFlash's containers run in UTC unless TZ is set)."""
    name = os.environ.get("TZ", "")
    try:
        if name:
            ZoneInfo(name)
            return name
    except (ZoneInfoNotFoundError, ValueError):
        pass
    return "UTC"


def _zone(name: str | None) -> ZoneInfo:
    return ZoneInfo(name or server_tz_name())


def default_rule(channel: str) -> ChannelRule:
    """The rule a channel follows when none is saved (not added to the session)."""
    return ChannelRule(
        channel=channel,
        all_apps=True,
        app_ids=[],
        kinds=None,
        min_severity=None,
        quiet_start=None,
        quiet_end=None,
        quiet_tz=None,
        rate_minutes=0,
        last_sent_at=None,
    )


def rule_of(db: Session, channel: str, *, lock: bool = False) -> ChannelRule:
    """The channel's saved rule, or the default. lock: hold the row until commit, so two
    deliveries can't both use the same rate-limit slot."""
    q = select(ChannelRule).where(ChannelRule.channel == channel)
    if lock:
        q = q.with_for_update()
    return db.scalars(q).first() or default_rule(channel)


def is_default(rule: ChannelRule) -> bool:
    d = default_rule(rule.channel)
    return all(_value(rule, f) == _value(d, f) for f in FIELDS)


def _value(rule: ChannelRule, field: str) -> Any:
    v = getattr(rule, field)
    if field == "all_apps":
        return True if v is None else bool(v)
    if field == "app_ids":
        return [] if rule.all_apps is not False else sorted(v or [])
    if field == "rate_minutes":
        return int(v or 0)
    return v


# --- the decision -----------------------------------------------------------------------------


def passes(rule: ChannelRule, alert: Alert) -> bool:
    """Whether the rule wants this alert at all (apps, kinds, severity floor). Alerts not about
    one app pass the app filter; alerts without a severity pass the floor."""
    if (
        rule.all_apps is False
        and alert.app_id is not None
        and alert.app_id not in (rule.app_ids or [])
    ):
        return False
    # A reminder isn't a kind to tick: it goes wherever anything is ticked.
    ticked = alert.kind in (rule.kinds or []) or (alert.kind == REMINDER and bool(rule.kinds))
    if rule.kinds is not None and not ticked:
        return False
    if rule.min_severity and alert.severity is not None:
        return _RANK.get(alert.severity, 0) >= _RANK[rule.min_severity]
    return True


def _hm(text: str) -> time:
    h, m = text.split(":")
    return time(int(h), int(m))


def quiet_until(rule: ChannelRule, now: datetime) -> datetime | None:
    """When the quiet hours going on at `now` end (UTC), or None when it isn't quiet. A window
    whose start is after its end runs over midnight (22:00 to 07:00)."""
    if not rule.quiet_start or not rule.quiet_end:
        return None
    tz = _zone(rule.quiet_tz)
    local = now.astimezone(tz)
    start, end, t = _hm(rule.quiet_start), _hm(rule.quiet_end), local.time()
    if start < end:
        if not start <= t < end:
            return None
        day = local.date()
    elif t >= start:
        day = local.date() + timedelta(days=1)
    elif t < end:
        day = local.date()
    else:
        return None
    return datetime.combine(day, end, tzinfo=tz).astimezone(UTC)


def rate_until(rule: ChannelRule, now: datetime) -> datetime | None:
    """When the rate limit lets the channel send again, or None when it may send now."""
    if not rule.rate_minutes or rule.last_sent_at is None:
        return None
    free = rule.last_sent_at + timedelta(minutes=rule.rate_minutes)
    return free if now < free else None


def blocked_until(rule: ChannelRule, now: datetime) -> tuple[str, datetime] | None:
    """Why and until when the channel can't send an ordinary alert now; None when it can."""
    q, r = quiet_until(rule, now), rate_until(rule, now)
    if q is None and r is None:
        return None
    return ("quiet" if q else "rate"), max(q or now, r or now)


def picks_preview(db: Session, rule: ChannelRule, alert: Alert) -> bool:
    """Alerts about a preview app go out only on a channel whose rule picks that preview by name
    (a rule for all apps, or the default, doesn't): previews are short-lived copies."""
    if alert.app_id is None:
        return True
    app = db.get(App, alert.app_id)
    if app is None or app.parent_id is None:
        return True
    return rule.all_apps is False and alert.app_id in (rule.app_ids or [])


def decide(db: Session, alert: Alert, channel: str, now: datetime) -> Decision:
    """Send, skip or hold this alert on this channel. Test alerts always go out."""
    if alert.kind == "test":
        return SEND
    if alert.kind == DRILL:  # the timed test alert
        return _decide_timed_test(rule_of(db, channel, lock=True), now)
    if alert.app_id is not None and alert_mute.mutes(db.get(App, alert.app_id), alert.kind, now):
        return MUTED
    rule = rule_of(db, channel, lock=True)
    if not passes(rule, alert) or not picks_preview(db, rule, alert):
        return SKIP
    if urgent(alert.kind, alert.severity):
        return SEND
    blocked = blocked_until(rule, now)
    if blocked is not None:
        return Decision("hold", blocked[0], blocked[1])
    if sent_today(db, alert, channel, now) >= DAILY_CAP:
        return Decision("hold", CAP, day_start(now) + timedelta(days=1))
    return SEND


def _decide_timed_test(rule: ChannelRule, now: datetime) -> Decision:
    """A timed test alert should arrive when a person would see it: it waits for quiet hours, and
    nothing else holds it (no rate limit, no daily cap, no app or kind filter). A channel with no
    kind ticked gets nothing, so no test either."""
    if rule.kinds is not None and not rule.kinds:
        return SKIP
    quiet = quiet_until(rule, now)
    return Decision("hold", "quiet", quiet) if quiet is not None else SEND


def day_start(now: datetime) -> datetime:
    """Midnight before `now` in the server's time zone: where a channel's daily cap starts over."""
    local = now.astimezone(_zone(None))
    return local.replace(hour=0, minute=0, second=0, microsecond=0)


def sent_today(db: Session, alert: Alert, channel: str, now: datetime) -> int:
    """How many other alerts of this kind the channel sent since midnight."""
    rows = db.scalars(
        select(Alert.delivery).where(
            Alert.kind == alert.kind, Alert.at >= day_start(now), Alert.id != alert.id
        )
    )
    return sum(1 for delivery in rows if (delivery or {}).get(channel) == "sent")


def hold(db: Session, alert: Alert, channel: str, decision: Decision) -> AlertHold:
    assert decision.release_at is not None
    h = AlertHold(
        channel=channel, alert_id=alert.id, reason=decision.reason, release_at=decision.release_at
    )
    db.add(h)
    db.flush()
    return h


def _due(now: datetime) -> ColumnElement[bool]:
    """Holds that may go out once the channel is open: all but the ones over the daily cap,
    which wait for their day to end."""
    return or_(AlertHold.reason != CAP, AlertHold.release_at <= now)


def holds_of(db: Session, channel: str, now: datetime) -> list[AlertHold]:
    """The channel's holds that may go out now, oldest first."""
    return list(
        db.scalars(
            select(AlertHold).where(AlertHold.channel == channel, _due(now)).order_by(AlertHold.id)
        )
    )


def drop_holds(db: Session, holds: list[AlertHold]) -> None:
    if holds:
        db.execute(delete(AlertHold).where(AlertHold.id.in_([h.id for h in holds])))


def mark_sent(db: Session, channel: str, now: datetime) -> None:
    """Remember the channel's last message for its rate limit (only a saved rule has one)."""
    rule = db.get(ChannelRule, channel)
    if rule is not None:
        rule.last_sent_at = now


def held_counts(db: Session) -> dict[str, int]:
    rows = db.execute(select(AlertHold.channel, func.count()).group_by(AlertHold.channel)).all()
    return {str(ch): int(n) for ch, n in rows}


def queue_due_bundles(db: Session, now: datetime) -> int:
    """Queue one bundle delivery for each channel whose held alerts may go out now (quiet hours
    over, rate-limit window over, the capped day ended, or the rule changed). The worker calls
    this every 30 seconds."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    waiting = set(db.scalars(select(AlertHold.channel).where(_due(now)).distinct()))
    queued = 0
    for channel in sorted(waiting):
        if blocked_until(rule_of(db, channel), now) is not None:
            continue
        open_job = db.scalar(
            select(Job.id)
            .where(
                Job.kind == BUNDLE_JOB,
                Job.status.in_(["queued", "running"]),
                Job.payload["channel"].as_string() == channel,
            )
            .limit(1)
        )
        if open_job is None:
            enqueue(db, BUNDLE_JOB, {"channel": channel}, max_attempts=3)
            queued += 1
    db.commit()
    return queued


# --- reading and saving -----------------------------------------------------------------------


def rule_out(db: Session, rule: ChannelRule, now: datetime | None = None) -> dict[str, Any]:
    """The rule in the shape the dashboard and MCP show, with what it is doing right now."""
    now = now or datetime.now(UTC)
    known = set(db.scalars(select(App.id)))
    blocked = blocked_until(rule, now)
    return {
        "channel": rule.channel,
        "all_apps": rule.all_apps is not False,
        "app_ids": [i for i in (rule.app_ids or []) if i in known]
        if rule.all_apps is False
        else [],
        "kinds": list(rule.kinds) if rule.kinds is not None else None,
        "min_severity": rule.min_severity,
        "quiet_start": rule.quiet_start,
        "quiet_end": rule.quiet_end,
        "quiet_tz": rule.quiet_tz,
        "rate_minutes": int(rule.rate_minutes or 0),
        "is_default": is_default(rule),
        "holding_until": blocked[1] if blocked else None,
        "holding_because": blocked[0] if blocked else None,
    }


def describe(rule: ChannelRule) -> str:
    """The rule in a few plain words, for the activity log."""
    parts = [
        "all apps" if rule.all_apps is not False else f"{len(rule.app_ids or [])} picked apps",
        "every kind that is on" if rule.kinds is None else f"{len(rule.kinds)} kinds",
        {"medium": "medium and up", "critical": "critical only"}.get(
            rule.min_severity or "", "any severity"
        ),
    ]
    if rule.quiet_start and rule.quiet_end:
        parts.append(
            f"quiet {rule.quiet_start} to {rule.quiet_end} ({rule.quiet_tz or server_tz_name()})"
        )
    else:
        parts.append("no quiet hours")
    parts.append(
        f"at most 1 message per {rule.rate_minutes} min" if rule.rate_minutes else "no rate limit"
    )
    return ", ".join(parts)


def check(db: Session, channel: str, values: Mapping[str, Any]) -> dict[str, Any]:
    """Check a full set of rule fields and return them cleaned (RuleInvalid says what's wrong)."""
    if channel not in CHANNELS:
        raise RuleInvalid(f"Unknown channel {channel!r}. Pick from {list(CHANNELS)}.")
    unknown = sorted(set(values) - set(FIELDS))
    if unknown:
        raise RuleInvalid(f"Unknown rule fields {unknown}.")
    all_apps = bool(values.get("all_apps", True))
    app_ids = sorted({int(i) for i in values.get("app_ids") or []})
    if not all_apps:
        if not app_ids:
            raise RuleInvalid("Pick at least one app, or choose all apps.")
        found = set(db.scalars(select(App.id).where(App.id.in_(app_ids))))
        missing = sorted(set(app_ids) - found)
        if missing:
            raise RuleInvalid(f"No apps with ids {missing}.")
    else:
        app_ids = []
    kinds = values.get("kinds")
    if kinds is not None:
        bad = sorted(set(kinds) - set(ALL_KINDS))
        if bad:
            raise RuleInvalid(f"Unknown alert kinds {bad}. Pick from {ALL_KINDS}.")
        kinds = None if set(kinds) == set(ALL_KINDS) else [k for k in ALL_KINDS if k in kinds]
    floor = values.get("min_severity") or None
    if floor is not None and floor not in FLOORS:
        raise RuleInvalid("Minimum severity is medium, critical, or empty for any.")
    start, end = values.get("quiet_start") or None, values.get("quiet_end") or None
    tz = values.get("quiet_tz") or None
    if (start is None) != (end is None):
        raise RuleInvalid("Quiet hours need both a start and an end time.")
    if start is not None and end is not None:
        for t in (start, end):
            if not _HM.fullmatch(str(t)):
                raise RuleInvalid(f"{t!r} isn't a time. Use HH:MM, 24-hour (22:00).")
        if start == end:
            raise RuleInvalid("Quiet hours can't start and end at the same time.")
    if tz is not None:
        try:
            ZoneInfo(str(tz))
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise RuleInvalid(f"Unknown time zone {tz!r}. Use a name like Europe/Zagreb.") from exc
    if start is None:
        tz = None
    rate = values.get("rate_minutes") or 0
    if isinstance(rate, bool) or not isinstance(rate, int) or not 0 <= rate <= MAX_RATE_MINUTES:
        raise RuleInvalid(f"The rate limit is whole minutes from 0 (off) to {MAX_RATE_MINUTES}.")
    return {
        "all_apps": all_apps,
        "app_ids": app_ids,
        "kinds": kinds,
        "min_severity": floor,
        "quiet_start": start,
        "quiet_end": end,
        "quiet_tz": tz,
        "rate_minutes": rate,
    }


def current_values(rule: ChannelRule) -> dict[str, Any]:
    return {f: getattr(rule, f) for f in FIELDS}


def save_rule(db: Session, channel: str, values: Mapping[str, Any]) -> tuple[ChannelRule, bool]:
    """Save a channel's rule from a full set of fields. Returns the rule and whether anything
    changed. A rule equal to the default is stored as no row."""
    clean = check(db, channel, values)
    row = db.get(ChannelRule, channel)
    before = current_values(row) if row is not None else current_values(default_rule(channel))
    rule = row or default_rule(channel)
    for f, v in clean.items():
        setattr(rule, f, v)
    changed = current_values(rule) != before
    if is_default(rule):
        if row is not None:
            db.delete(row)
            db.flush()
        return default_rule(channel), changed
    if row is None:
        db.add(rule)
    db.flush()
    return rule, changed
