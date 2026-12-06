"""Muting an app's alerts (App settings → Alerts, or MCP update_app_settings; admins only), for a
noisy staging app. A muted app's alerts are still made and listed in Alerts; no channel gets them
(delivery "muted"), and alerts already held for quiet hours or a rate limit are dropped from their
bundle when it goes out. A mute lasts until turned off or until a time. App down and back up still
go out unless the mute says they don't (alerts_mute_down): muting a staging app shouldn't hide a
production outage you muted by mistake. Test alerts and alerts about no app are never muted.

Uses: app.models.App, app.services.events. Used by: app.services.channel_rules (deciding),
worker.jobs.deliver (held bundles), app.routes.apps, app.services.app_update, app.mcptools.apps,
app.schemas.apps.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from app.services.events import log_event

# Kinds a mute leaves alone unless alerts_mute_down is set.
DOWN_KINDS = frozenset({"app_down", "app_up"})
MAX_DAYS = 366
MODES = ("off", "forever", "until")


class MuteInvalid(ValueError):
    """A mute that can't be saved; the message says why."""


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(UTC)


def is_active(app: App, now: datetime | None = None) -> bool:
    """Whether the app's mute is on right now (a mute whose time has passed is off)."""
    if not app.alerts_muted:
        return False
    until = app.alerts_muted_until
    return until is None or _now(now) < until


def mutes(app: App | None, kind: str, now: datetime | None = None) -> bool:
    """Whether this alert kind about this app stays off the channels."""
    if app is None or kind == "test" or not is_active(app, now):
        return False
    return kind not in DOWN_KINDS or bool(app.alerts_mute_down)


def describe(app: App, now: datetime | None = None) -> str:
    if not is_active(app, now):
        return "Alerts on"
    until = app.alerts_muted_until
    when = f"until {until.astimezone(UTC):%Y-%m-%d %H:%M} UTC" if until else "until turned off"
    down = "everything muted" if app.alerts_mute_down else "App down still alerts"
    return f"Alerts muted {when}; {down}"


def mute_out(app: App, now: datetime | None = None) -> dict[str, Any]:
    """The mute in the shape MCP get_app shows."""
    active = is_active(app, now)
    return {
        "muted": active,
        "until": app.alerts_muted_until.isoformat() if active and app.alerts_muted_until else None,
        "app_down_muted": bool(app.alerts_mute_down) if active else False,
        "text": describe(app, now),
    }


def apply(
    db: Session,
    app: App,
    mode: str,
    until: datetime | None = None,
    mute_down: bool | None = None,
    *,
    actor: str = "user",
    by: str = "",
    data: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> None:
    """Turn the mute off, on until turned off ("forever") or on until a time. mute_down None keeps
    the saved choice. Logs one settings_changed event."""
    now = _now(now)
    if mode not in MODES:
        raise MuteInvalid("mute must be off, forever or until")
    if mode == "off":
        app.alerts_muted = False
        app.alerts_muted_until = None
    else:
        if mode == "until":
            if until is None:
                raise MuteInvalid("give the time the mute ends")
            if until.tzinfo is None:
                until = until.replace(tzinfo=UTC)
            if until <= now:
                raise MuteInvalid("the mute must end in the future")
            if until > now + timedelta(days=MAX_DAYS):
                raise MuteInvalid("a timed mute can last a year at most; use forever instead")
        app.alerts_muted = True
        app.alerts_muted_until = until if mode == "until" else None
    if mute_down is not None:
        app.alerts_mute_down = mute_down
    log_event(
        db,
        "settings_changed",
        f"{app.name}: {describe(app, now)}{by}",
        app_id=app.id,
        actor=actor,
        data={**(data or {}), "alerts_mute": mute_out(app, now)},
    )
