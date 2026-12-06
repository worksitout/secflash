"""The weekly digest's settings and schedule: whether it is on, the day and hour it goes out (in a
picked time zone or the server's), which channels get it (email goes to each person who opted in
from Settings → Account; ntfy, Telegram and the webhook get one message each), each person's
opt-in, and the worker's check that queues one digest job per week. Everything is kept in the
settings table; `digest_last_week` (the ISO week already queued) makes it go out once per week,
even when the worker restarts.

Uses: app.models (Job, Setting, User), app.services (settings, alerts, channel_rules), worker.queue.
Used by: app.routes.digest, app.routes.account, worker.main, worker.housekeeping,
worker.jobs.digest, app.mcptools.alerts.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Job, User
from app.services.alerts import CHANNELS, connected_channels
from app.services.channel_rules import server_tz_name
from app.services.settings import get_setting, is_set, set_setting

# Hidden for now, owner decision 2026-11-18. While False the worker queues and sends no weekly
# digest and nothing says when the next one goes out; the routes, the saved settings and the
# opt-ins stay. The dashboard has its own switch: web/src/lib/digest.ts (WEEKLY_DIGEST_ON).
WEEKLY_DIGEST_ON = False

KIND = "weekly_digest"
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
DEFAULT_DAY = 0  # Monday
DEFAULT_HOUR = 8
# pg_advisory_xact_lock key, so two workers can't both queue this week's digest.
_LOCK = 0x5EC_D16E

ENABLED = "digest_enabled"
DAY = "digest_day"
HOUR = "digest_hour"
TZ = "digest_tz"
CHANNELS_KEY = "digest_channels"
# A weekly summary is nothing to page anyone about.
DIGEST_CHANNELS = tuple(c for c in CHANNELS if c != "pagerduty")
LAST_WEEK = "digest_last_week"
LAST_SENT = "digest_last_sent_at"


class DigestInvalid(ValueError):
    """Digest settings that can't be saved; the message says why in plain words."""


@dataclass
class Config:
    enabled: bool = False
    day: int = DEFAULT_DAY
    hour: int = DEFAULT_HOUR
    tz: str | None = None
    channels: list[str] = field(default_factory=lambda: ["email"])

    def describe(self) -> str:
        if not self.enabled:
            return "off"
        where = ", ".join(self.channels) or "no channel"
        zone = self.tz or server_tz_name()
        return f"on, {DAYS[self.day]} at {self.hour:02d}:00 ({zone}), to {where}"


def _int(text: str, default: int, top: int) -> int:
    return int(text) if text.isdigit() and 0 <= int(text) <= top else default


def get_config(db: Session) -> Config:
    raw = get_setting(db, CHANNELS_KEY, "email")
    chans = [] if raw == "none" else [c for c in raw.split(",") if c in DIGEST_CHANNELS]
    return Config(
        enabled=get_setting(db, ENABLED) == "true",
        day=_int(get_setting(db, DAY), DEFAULT_DAY, 6),
        hour=_int(get_setting(db, HOUR), DEFAULT_HOUR, 23),
        tz=get_setting(db, TZ) or None,
        channels=[c for c in DIGEST_CHANNELS if c in chans],
    )


def check(values: Mapping[str, Any]) -> Config:
    """A full set of digest settings, checked (DigestInvalid says what's wrong)."""
    day, hour = values.get("day", DEFAULT_DAY), values.get("hour", DEFAULT_HOUR)
    if isinstance(day, bool) or not isinstance(day, int) or not 0 <= day <= 6:
        raise DigestInvalid("The day is 0 (Monday) to 6 (Sunday).")
    if isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour <= 23:
        raise DigestInvalid("The hour is a whole hour from 0 to 23.")
    tz = values.get("tz") or None
    if tz is not None:
        try:
            ZoneInfo(str(tz))
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise DigestInvalid(
                f"Unknown time zone {tz!r}. Use a name like Europe/Zagreb."
            ) from exc
    chans = list(values.get("channels") or [])
    bad = sorted(set(chans) - set(DIGEST_CHANNELS))
    if bad:
        raise DigestInvalid(f"Unknown channels {bad}. Pick from {list(DIGEST_CHANNELS)}.")
    enabled = bool(values.get("enabled", False))
    if enabled and not chans:
        raise DigestInvalid("Pick at least one channel for the digest, or turn it off.")
    return Config(enabled, day, hour, tz, [c for c in DIGEST_CHANNELS if c in chans])


def save_config(db: Session, values: Mapping[str, Any]) -> tuple[Config, bool]:
    """Save the digest settings. Returns them and whether anything changed. Turning it on (or
    moving its time) never sends at once for a slot already past this week: the first digest goes
    out at the next slot."""
    new = check(values)
    old = get_config(db)
    set_setting(db, ENABLED, "true" if new.enabled else "")
    set_setting(db, DAY, str(new.day))
    set_setting(db, HOUR, str(new.hour))
    set_setting(db, TZ, new.tz or "")
    set_setting(db, CHANNELS_KEY, ",".join(new.channels) or "none")
    changed = asdict(new) != asdict(old)
    if changed and new.enabled:
        now = datetime.now(UTC)
        if now >= slot(new, now):
            set_setting(db, LAST_WEEK, week_key(new, now))  # this week's slot is past: next week
    return new, changed


# --- people -----------------------------------------------------------------------------------


def _user_key(user_id: int) -> str:
    return f"digest_user:{user_id}"


def opted_in(db: Session, user_id: int) -> bool:
    return get_setting(db, _user_key(user_id)) == "on"


def set_opt_in(db: Session, user_id: int, on: bool) -> None:
    set_setting(db, _user_key(user_id), "on" if on else "")


def recipients(db: Session) -> list[User]:
    """The people who opted in to the digest by email, oldest account first."""
    return [u for u in db.scalars(select(User).order_by(User.id)) if opted_in(db, u.id)]


def mail_ready(db: Session) -> bool:
    """The digest email needs only a mail server; it goes to each person's own address."""
    return is_set(db, "smtp_host")


def channel_ready(db: Session) -> dict[str, bool]:
    out = connected_channels(db)
    out["email"] = mail_ready(db)
    return out


# --- the schedule -----------------------------------------------------------------------------


def _zone(cfg: Config) -> ZoneInfo:
    return ZoneInfo(cfg.tz or server_tz_name())


def week_key(cfg: Config, now: datetime) -> str:
    """The ISO week (2026-W44) `now` falls in, in the digest's time zone."""
    y, w, _ = now.astimezone(_zone(cfg)).isocalendar()
    return f"{y}-W{w:02d}"


def slot(cfg: Config, now: datetime) -> datetime:
    """This week's send time (UTC): the picked day and hour of the week `now` falls in."""
    local = now.astimezone(_zone(cfg))
    monday = local.date() - timedelta(days=local.weekday())
    day = monday + timedelta(days=cfg.day)
    return datetime(day.year, day.month, day.day, cfg.hour, tzinfo=_zone(cfg)).astimezone(UTC)


def due(cfg: Config, now: datetime, last_week: str) -> str | None:
    """The week to send now, or None. Due from the slot to the end of that local day, so a worker
    that was down at the hour still sends later that day, but never days late."""
    if not cfg.enabled or not cfg.channels:
        return None
    at = slot(cfg, now)
    if now < at or now.astimezone(_zone(cfg)).date() != at.astimezone(_zone(cfg)).date():
        return None
    key = week_key(cfg, now)
    return None if key == last_week else key


def queue_due_digest(db: Session, now: datetime) -> bool:
    """Queue this week's digest when it is due (the worker loop calls this every 30 seconds).
    The week is recorded in the same commit as the job, so a restart never sends it twice."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    if not WEEKLY_DIGEST_ON:
        return False
    cfg = get_config(db)
    if due(cfg, now, get_setting(db, LAST_WEEK)) is None:
        return False
    db.execute(select(func.pg_advisory_xact_lock(_LOCK)))
    key = due(cfg, now, get_setting(db, LAST_WEEK))  # again, under the lock
    if key is None:
        db.commit()
        return False
    set_setting(db, LAST_WEEK, key)
    enqueue(db, KIND, {"week": key, "done": []}, max_attempts=3)
    db.commit()
    return True


def queue_test(db: Session, user: User) -> Job:
    """A test digest now, to the chosen channels; email only to the person who asked (opted in or
    not). It doesn't count as this week's digest."""
    from worker.queue import enqueue

    return enqueue(
        db, KIND, {"week": "", "test": True, "user_id": user.id, "done": []}, max_attempts=1
    )


def record_sent(db: Session, now: datetime) -> None:
    set_setting(db, LAST_SENT, now.isoformat())


def last_sent(db: Session) -> datetime | None:
    raw = get_setting(db, LAST_SENT)
    return datetime.fromisoformat(raw) if raw else None


def next_slot(cfg: Config, now: datetime, last_week: str) -> datetime | None:
    """When the next digest goes out, for the settings card (None while it is off)."""
    if not WEEKLY_DIGEST_ON or not cfg.enabled or not cfg.channels:
        return None
    at = slot(cfg, now)
    if now < at:
        return at
    if due(cfg, now, last_week) is not None:
        return now
    return slot(cfg, now + timedelta(days=7))


def status(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """The digest settings with what they do right now, for the dashboard and MCP."""
    now = now or datetime.now(UTC)
    cfg = get_config(db)
    return {
        **asdict(cfg),
        "time_zone": server_tz_name(),
        "next_at": next_slot(cfg, now, get_setting(db, LAST_WEEK)),
        "last_sent_at": last_sent(db),
        "opted_in": len(recipients(db)),
        "ready": channel_ready(db),
    }
