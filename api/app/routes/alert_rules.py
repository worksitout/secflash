"""Alert channel rules (Settings → Notifications, admins only): for each alert channel whether it
is connected, whether its last send failed, how many alerts it is holding back, and its rule
(which apps, kinds and severities it gets, quiet hours, a rate limit); saving a rule logs who
changed it. The master on/off per alert kind stays the alerts_enabled setting
(PUT /api/settings).

Uses: app.services (channel_rules, alerts, events). Used by: app.main.
"""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import App, User
from app.services import channel_rules as rules
from app.services.alerts import (
    ALL_KINDS,
    ALWAYS_NOW,
    CHANNELS,
    connected_channels,
    enabled_kinds,
    failing_channels,
)
from app.services.events import log_event

router = APIRouter(prefix="/api/alerts/rules", tags=["alerts"])

Channel = Literal[
    "email",
    "ntfy",
    "telegram",
    "webhook",
    "slack",
    "discord",
    "teams",
    "matrix",
    "googlechat",
    "pagerduty",
]
Floor = Literal["medium", "critical"]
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


class RuleIn(BaseModel):
    """A channel's whole rule. Leave everything at its default to get every alert, as before."""

    all_apps: bool = True
    # The picked apps when all_apps is off.
    app_ids: list[int] = Field(default_factory=list, max_length=500)
    # None: every kind that is on. A list: only these.
    kinds: list[str] | None = None
    # None: any severity.
    min_severity: Floor | None = None
    # "HH:MM", 24-hour; both None: no quiet hours.
    quiet_start: str | None = None
    quiet_end: str | None = None
    # An IANA name (Europe/Zagreb); None: the server's time zone.
    quiet_tz: str | None = Field(default=None, max_length=64)
    # At most one message per this many minutes; 0: no limit.
    rate_minutes: int = Field(default=0, ge=0, le=rules.MAX_RATE_MINUTES)


class RuleOut(RuleIn):
    is_default: bool
    # When the channel is holding alerts back right now (quiet hours or the rate limit), until
    # when and why ("quiet" or "rate").
    holding_until: datetime | None
    holding_because: Literal["quiet", "rate"] | None


class ChannelOut(BaseModel):
    channel: Channel
    connected: bool
    # Connected, and its newest try to send ended in an error.
    last_error: bool
    # Alerts waiting to go out as one bundle.
    held: int
    rule: RuleOut


class KindOn(BaseModel):
    kind: str
    on: bool


class AppName(BaseModel):
    id: int
    name: str


class RulesOut(BaseModel):
    # The server's time zone, used when a rule names none.
    time_zone: str
    # Kinds no quiet hours or rate limit hold back, and that in words.
    always_now: list[str]
    always_now_text: str
    # How many alerts of one kind a channel sends a day before the rest wait for the day's
    # closing summary, and that in words.
    daily_cap: int
    daily_cap_text: str
    # The master switches (Alerts → What to alert on).
    kinds: list[KindOn]
    apps: list[AppName]
    channels: list[ChannelOut]


def _channel(
    db: Session, channel: str, held: dict[str, int], now: datetime, failing: set[str]
) -> ChannelOut:
    return ChannelOut.model_validate(
        {
            "channel": channel,
            "connected": connected_channels(db)[channel],
            "last_error": channel in failing,
            "held": held.get(channel, 0),
            "rule": rules.rule_out(db, rules.rule_of(db, channel), now),
        }
    )


@router.get("", response_model=RulesOut)
def read_rules(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> RulesOut:
    now = datetime.now(UTC)
    held = rules.held_counts(db)
    failing = failing_channels(db)
    on = enabled_kinds(db)
    apps = db.execute(select(App.id, App.name).order_by(App.name)).all()
    return RulesOut(
        time_zone=rules.server_tz_name(),
        always_now=sorted(ALWAYS_NOW),
        always_now_text=rules.ALWAYS_NOW_TEXT,
        daily_cap=rules.DAILY_CAP,
        daily_cap_text=rules.CAP_TEXT,
        kinds=[KindOn(kind=k, on=k in on) for k in ALL_KINDS],
        apps=[AppName(id=i, name=n) for i, n in apps],
        channels=[_channel(db, ch, held, now, failing) for ch in CHANNELS],
    )


@router.put("/{channel}", response_model=ChannelOut)
def save_rule(
    channel: Channel,
    body: RuleIn,
    db: Session = Depends(get_db),
    _: User = Depends(admin_user),
) -> ChannelOut:
    try:
        rule, changed = rules.save_rule(db, channel, body.model_dump())
    except rules.RuleInvalid as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if changed:
        log_event(
            db,
            "settings_changed",
            f"Alert rule for {CHANNEL_NAME[channel]} changed: {rules.describe(rule)}",
            actor="user",
            data={"channel": channel},
        )
    db.commit()
    return _channel(db, channel, rules.held_counts(db), datetime.now(UTC), failing_channels(db))
