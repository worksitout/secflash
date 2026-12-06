"""Schedule words: the hours between scheduled scans or audits for off, daily, weekly and monthly
with the plain name for a number of hours, and a number of minutes in words for the timers on the
Schedules page.

Uses: nothing. Used by: app.mcptools (apps, servers), app.services (schedules, schedule_board),
app.routes.schedules, core.uptime.
"""

PRESETS = {"off": 0, "daily": 24, "weekly": 168, "monthly": 720}


def schedule_name(hours: int) -> str:
    """ "weekly" for 168, "off" for 0, "every 12 hours" for anything that isn't a preset."""
    for name, h in PRESETS.items():
        if h == hours:
            return name
    return f"every {hours} hours"


def every_words(minutes: int) -> str:
    """ "every 5 minutes", "every hour", "every 3 hours", "every day", or "off" for 0."""
    if minutes <= 0:
        return "off"
    for size, name in ((1440, "day"), (60, "hour")):
        if minutes % size == 0:
            n = minutes // size
            return f"every {name}" if n == 1 else f"every {n} {name}s"
    return "every minute" if minutes == 1 else f"every {minutes} minutes"
