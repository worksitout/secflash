"""How often Gatus checks an app or server: every minute unless someone saved another timing, which
is kept inside the limits here. Timings are saved in whole minutes; 0 (uptime has no off) means
the 30-second check, the fastest choice. Certificate and domain expiry have their own endpoints on
a slow timing of their own: reading domain expiry is a rate-limited lookup and Gatus refuses an
interval under 5 minutes on an endpoint that does it, so it stays out of the availability check.
web/src/lib/uptime.ts (checkEvery) mirrors this rule.

Uses: core.schedules. Used by: worker.jobs.uptime (the Gatus config), worker.jobs.tls,
app.routes.schedules, app.services (scans re-check text, schedules, schedule_board).
"""

from typing import Any

from core.schedules import every_words

HALF_MINUTE = 0  # the saved value of the 30-second check
MIN_MINUTES = HALF_MINUTE
DEFAULT_MINUTES = 1
# Gatus calls something down after 3 failed checks in a row: an alert within about 3 minutes at
# the default, 90 minutes at the slowest.
MAX_MINUTES = 30
CHOICES = (HALF_MINUTE, 1, 2, 5, 10, 15, 30)
EXPIRY_INTERVAL = "1h"  # Certificates and domains expire in days. Gatus's floor for WHOIS is 5m.


def has_domain(host: str) -> bool:
    """True for a name like shop.example; False for an IP address (or a bare hostname)."""
    return "." in host and not host.replace(".", "").isdigit()


def effective(saved: int | None = None) -> int:
    """The saved value in use: the saved timing inside the limits, or the default."""
    return DEFAULT_MINUTES if saved is None else max(MIN_MINUTES, min(saved, MAX_MINUTES))


def check_interval(saved: int | None = None) -> str:
    """The Gatus interval of an availability check: "1m", "30s" or a saved timing like "15m"."""
    minutes = effective(saved)
    return "30s" if minutes == HALF_MINUTE else f"{minutes}m"


def check_every(saved: int | None = None) -> str:
    """The same interval in words: "every minute", "every 30 seconds" or "every 15 minutes"."""
    minutes = effective(saved)
    return "every 30 seconds" if minutes == HALF_MINUTE else every_words(minutes)


def options(saved: int | None = None) -> list[dict[str, Any]]:
    """The Schedules page's choices, plus the value in use if it isn't one of them (set over the
    API), so opening the page never changes it."""
    now = effective(saved)
    return [{"minutes": m, "label": check_every(m)} for m in sorted({*CHOICES, now})]
