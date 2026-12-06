"""User-set timers: how often each background check runs, read by the worker through one place.
Nothing saved means the built-in default, so an install that never opens the Schedules page runs
exactly as before. Each timer has a minimum and a maximum that protect a 4 GB box, and Off only
where stopping it hurts nothing but its own answers. Values live in the settings table (0 is Off,
empty is the default); uptime is per app and server, so it lives on their rows (uptime_minutes).
Attack-style checks are never timers: save refuses them by name. MCP can read
the timings but has nothing that changes them.

Uses: app.services.settings, core.checks, core.schedules, core.uptime, worker.jobs.cloud
(PROVIDERS). Used by: worker.scheduling, worker.jobs (cloud.run, detect.run, drift.run,
server.health, server.watch, site_watch.run, threats.run), app.routes.schedules, app.services
(detections, drift, schedule_board, server_watch, threats), app.mcptools.servers.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.db import utcnow
from app.services.settings import get_setting, set_setting
from core import uptime
from core.checks import attack_kinds
from core.schedules import every_words
from worker.jobs.cloud import PROVIDERS, Provider

HEALTH = "health"
HOST_WATCH = "host_watch"
SERVER_WATCH = "server_watch"
THREATS = "threats"
COMMIT_POLL = "commit_poll"
LATEST = "package_latest"
DRIFT = "drift"
SITE_WATCH = "site_watch"
NUCLEI_NEW = "nuclei_new"
LAST_COMMIT_POLL = "schedule_commit_poll_last_at"
LAST_NUCLEI_NEW = "schedule_nuclei_new_last_at"
NUCLEI_NEW_RELEASE = "schedule_nuclei_new_release"
LAST_LATEST = "schedule_package_latest_last_at"

HOUR = 60
DAY = 24 * HOUR


class ScheduleInvalid(ValueError):
    """A timing that can't be saved; the message says why in plain words."""


class ManualOnly(ScheduleInvalid):
    """An attack-style check: these never run on a timer."""


class UnknownTimer(ScheduleInvalid):
    pass


@dataclass(frozen=True)
class Timer:
    key: str
    label: str
    what: str
    default: int  # minutes
    minimum: int
    maximum: int
    choices: tuple[int, ...]
    # Set when it may be turned off: what stops, in plain words.
    off_note: str = ""
    group: str = "checks"

    @property
    def setting(self) -> str:
        return f"schedule_{self.key}_minutes"

    @property
    def can_turn_off(self) -> bool:
        return bool(self.off_note)


def cloud_key(provider: str) -> str:
    return f"cloud_{provider}"


def _cloud_timer(provider: str, info: Provider) -> Timer:
    """A hosting account's timer, or for GitHub, which is no hosting account, one among the
    plain checks."""
    name = info.name
    what = f"Read-only check of your {name} account."
    if not info.hosting:
        name = f"{name} repo settings"
        what = "Reads the security settings of the repos linked to your apps."
    return Timer(
        key=cloud_key(provider),
        label=name,
        what=what,
        default=DAY,
        minimum=HOUR,  # the provider's rate limits, and each one is a job on the light worker
        maximum=7 * DAY,
        choices=(HOUR, 6 * HOUR, 12 * HOUR, DAY, 3 * DAY, 7 * DAY),
        off_note=f"Nothing will check {name} until you run it yourself on the Cloud page.",
        group="hosting" if info.hosting else "checks",
    )


_TIMERS = [
    Timer(
        key=HEALTH,
        label="Machine health",
        what="Memory, swap, load and disks of the box SecFlash runs on.",
        default=1,
        minimum=1,  # a quick file read, but one job on the light worker each time
        maximum=HOUR,
        choices=(1, 5, 10, 15, 30, HOUR),
        # No off_note: this is all that warns about the box itself running out of disk or memory.
    ),
    Timer(
        key=HOST_WATCH,
        label="Host watch",
        what="Compares accounts, SSH keys, sudo rules, cron, systemd, PAM and listening ports of "
        "the box SecFlash runs on with the last look, and reads its new logins, CPU use, bytes "
        "sent and open connections.",
        default=1,
        minimum=1,  # file reads under a second, but one job on the light worker each time
        maximum=HOUR,
        choices=(1, 5, 10, 15, 30, HOUR),
        off_note="Nothing will notice a new SSH key, account, cron job or listening port on this "
        "box between server audits, and nothing reads its logins.",
    ),
    Timer(
        key=SERVER_WATCH,
        label="Updates and backup watch",
        what="Reads whether automatic security updates are on and still running, which security "
        "updates and reboot are waiting, and when the last good backup finished, on the box "
        "SecFlash runs on.",
        default=6 * HOUR,
        minimum=HOUR,  # apt refreshes its lists once a day; an hour is as fresh as it gets
        maximum=DAY,
        choices=(HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY),
        off_note="Nothing will notice automatic updates being turned off or stopping, updates or "
        "a reboot left waiting, or backups that stopped.",
    ),
    Timer(
        key=THREATS,
        label="Threat matching",
        what="New public advisories compared with what you run.",
        default=HOUR,
        minimum=15,  # up to 2 minutes of the light worker each run, holding up alerts behind it
        maximum=DAY,
        choices=(15, 30, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY),
        off_note="Nothing will look for new holes in what you run. Reports still find known ones.",
    ),
    Timer(
        key=DRIFT,
        label="App changes",
        what="Compares each app's DNS, certificate, security headers and scripts with the last "
        "look.",
        default=HOUR,
        minimum=HOUR,  # about 5 requests to each app per look; the plan keeps that to an hour
        maximum=DAY,
        choices=(HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY),
        off_note="Nothing will notice a changed DNS record, certificate, header or script "
        "between reports.",
    ),
    Timer(
        key=SITE_WATCH,
        label="Site content watch",
        what="Reads the home page and up to four more pages of each app and compares them with "
        "the last look: a new form that sends passwords elsewhere, a script from a new host, a "
        "page that is no longer your site.",
        default=30,
        minimum=15,  # up to 5 requests to each app per look, one app per pass of the light worker
        maximum=DAY,
        choices=(15, 30, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY),
        off_note="Nothing will notice a defaced page, a phishing form or a redirect on your "
        "sites between reports.",
    ),
    Timer(
        key=COMMIT_POLL,
        label="Code scan commit check",
        what="Asks GitHub for new commits on connected repos, and scans the code when one lands.",
        default=10,
        minimum=5,  # a new commit starts a heavy code scan; these wait in the one heavy queue
        maximum=DAY,
        choices=(5, 10, 30, HOUR, 6 * HOUR, DAY),
        off_note="Nothing will look for new commits. Only a GitHub webhook or a person can start "
        "a code scan.",
    ),
    Timer(
        key=LATEST,
        label="Newest package versions",
        what="Asks npm and PyPI for the newest version of your apps' packages, by name only.",
        default=DAY,
        minimum=DAY,  # at most daily: both are free public services, and a day is fresh enough
        maximum=7 * DAY,
        choices=(DAY, 3 * DAY, 7 * DAY),
        off_note="Inventory stops showing which packages are outdated. Threats are not affected.",
    ),
    Timer(
        key=NUCLEI_NEW,
        label="New Nuclei templates",
        what="When the weekly template refresh brings a new release, runs only the templates "
        "that release added, once on each live website app. Never the CVE or attack-style ones.",
        default=7 * DAY,
        minimum=7 * DAY,  # follows the weekly refresh; a release is never run twice
        maximum=7 * DAY,
        choices=(7 * DAY,),
        off_note="New exposure templates will only be tried when a full report runs them.",
    ),
    *(_cloud_timer(p, info) for p, info in PROVIDERS.items()),
]
TIMERS: dict[str, Timer] = {t.key: t for t in _TIMERS}


def _allowed(timer: Timer, value: int) -> bool:
    return timer.can_turn_off if value == 0 else timer.minimum <= value <= timer.maximum


def minutes(db: Session, key: str) -> int:
    """The minutes between runs, 0 for off. A value that no longer fits reads as the default."""
    timer = TIMERS[key]
    saved = get_setting(db, timer.setting)
    if saved.isdecimal() and _allowed(timer, int(saved)):
        return int(saved)
    return timer.default


def every(db: Session, key: str) -> timedelta | None:
    """The gap between runs, or None when it's off."""
    value = minutes(db, key)
    return timedelta(minutes=value) if value else None


def _check(timer: Timer, value: int) -> None:
    if value == 0 and not timer.can_turn_off:
        raise ScheduleInvalid(f"{timer.label} can't be turned off.")
    if 0 < value < timer.minimum:
        raise ScheduleInvalid(
            f"{timer.label} can't run more often than {every_words(timer.minimum)}."
        )
    if value > timer.maximum:
        raise ScheduleInvalid(f"{timer.label} has to run at least {every_words(timer.maximum)}.")


def save(db: Session, key: str, value: int | None) -> tuple[int, int]:
    """Save a timer's minutes (None: back to the default). Returns the old and new minutes."""
    if key in attack_kinds():
        raise ManualOnly("Attack-style checks are manual only. They can never run on a timer.")
    timer = TIMERS.get(key)
    if timer is None:
        raise UnknownTimer(f"No timer called {key}.")
    if value is not None:
        _check(timer, value)
    old = minutes(db, key)
    set_setting(db, timer.setting, "" if value is None else str(value))
    return old, timer.default if value is None else value


def check_uptime(label: str, value: int | None) -> None:
    """Uptime has no Off (the app's certificate and domain expiry checks go with it, and pausing an
    app is the way to stop it), so 0 is the 30-second check (core.uptime)."""
    if value is None:
        return
    if value < uptime.MIN_MINUTES:
        raise ScheduleInvalid(f"Uptime of {label} can't be turned off.")
    if value > uptime.MAX_MINUTES:
        raise ScheduleInvalid(
            f"Uptime of {label} has to run at least {every_words(uptime.MAX_MINUTES)}."
        )


def note_commit_poll(db: Session) -> None:
    """Remember the commit check, for the next-run time on the Schedules page."""
    set_setting(db, LAST_COMMIT_POLL, utcnow().isoformat())


def last_commit_poll(db: Session) -> datetime | None:
    raw = get_setting(db, LAST_COMMIT_POLL)
    return datetime.fromisoformat(raw) if raw else None


def note_latest_check(db: Session, at: datetime | None = None) -> None:
    """Remember the newest-version check, for its timing and the Schedules page."""
    set_setting(db, LAST_LATEST, (at or utcnow()).isoformat())


def last_latest_check(db: Session) -> datetime | None:
    raw = get_setting(db, LAST_LATEST)
    return datetime.fromisoformat(raw) if raw else None


def note_nuclei_new(db: Session, release: str) -> None:
    """Remember the release whose new templates were just queued, and when."""
    set_setting(db, NUCLEI_NEW_RELEASE, release)
    set_setting(db, LAST_NUCLEI_NEW, utcnow().isoformat())


def last_nuclei_new(db: Session) -> tuple[datetime | None, str]:
    """When new templates were last queued, and the release they came from."""
    raw = get_setting(db, LAST_NUCLEI_NEW)
    return (datetime.fromisoformat(raw) if raw else None), get_setting(db, NUCLEI_NEW_RELEASE)


def timings(db: Session) -> list[dict[str, str]]:
    """Each timer in words, for MCP (read only)."""
    return [{"check": t.label, "every": every_words(minutes(db, t.key))} for t in _TIMERS]
