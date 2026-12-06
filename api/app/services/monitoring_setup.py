"""Monitoring's setup: four steps (what to watch, what it reads, timers, where alerts go), each item
ticked from what is really set up, never from a click, with a link to where it's done. Only ever
says whether a key is set, never the key. Whether the wizard is finished or skipped is one setting
for the whole install, so it stops opening once an admin has been through it.

Uses: app.models, app.services (alerts, schedules, settings), core.schedules, worker.jobs.cloud.
Used by: app.routes.monitoring.
"""

from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, Server
from app.services import schedules
from app.services.alerts import CHANNELS_LINK, connected_channels
from app.services.settings import get_setting, is_set, set_setting
from core.schedules import every_words
from worker.jobs.cloud import PROVIDERS

FINISHED_KEY = "monitoring_setup_finished"
SCHEDULES = "/monitoring/schedules"
CHANNEL_NAMES = {"ntfy": "ntfy", "pagerduty": "PagerDuty", "webhook": "Webhook"}


@dataclass(frozen=True)
class Item:
    id: str
    title: str
    # Where it stands now, in a few words.
    detail: str
    done: bool
    href: str
    # Only an admin can do it; a member is told so.
    admin_only: bool = False
    # Monitoring works without it, so the step can be done with this still open.
    optional: bool = False


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    text: str
    items: list[Item]

    @property
    def done(self) -> bool:
        return all(i.done for i in self.items if not i.optional)


def _count(n: int, word: str, plural: str = "") -> str:
    return f"{n} {word}" if n == 1 else f"{n} {plural or word + 's'}"


def _watch(db: Session) -> list[Item]:
    apps = db.scalar(select(func.count(App.id)).where(App.parent_id.is_(None))) or 0
    repos = (
        db.scalar(select(func.count(App.id)).where(App.parent_id.is_(None), App.repo.is_not(None)))
        or 0
    )
    servers = db.scalar(select(func.count(Server.id))) or 0
    return [
        Item("apps", "Apps", _count(apps, "app") if apps else "No apps yet", apps > 0, "/apps"),
        Item(
            "repos",
            "Repos",
            f"{_count(repos, 'repo')} connected" if repos else "No repo connected",
            repos > 0,
            "/apps",
            optional=True,
        ),
        Item(
            "servers",
            "Servers",
            _count(servers, "server") if servers else "No server yet",
            servers > 0,
            "/servers",
            optional=True,
        ),
    ]


def _sources(db: Session) -> list[Item]:
    box = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
    github = is_set(db, "github_token")
    reading = box is not None and box.health_at is not None
    hosting = [i.name for i in PROVIDERS.values() if i.hosting and is_set(db, i.secret)]
    return [
        Item(
            "github",
            "GitHub token, to watch repos",
            "Connected" if github else "Not connected",
            github,
            "?integrations=github",
            admin_only=True,
        ),
        Item(
            "inside_checks",
            "Inside checks on this box",
            "Reading this box" if reading else "No reading yet",
            reading,
            f"/servers/{box.id}" if box else "/servers",
            admin_only=True,
        ),
        Item(
            "hosting",
            "Hosting accounts",
            ", ".join(hosting) if hosting else "None connected",
            bool(hosting),
            "?integrations=cloud",
            admin_only=True,
            optional=True,
        ),
    ]


def _timer(db: Session, id_: str, title: str, key: str) -> Item:
    minutes = schedules.minutes(db, key)
    detail = every_words(minutes).capitalize() if minutes else "Off"
    return Item(id_, title, detail, minutes > 0, SCHEDULES, admin_only=True)


def _alerts(db: Session) -> list[Item]:
    on = [ch for ch, connected in connected_channels(db).items() if connected]
    names = [CHANNEL_NAMES.get(ch, ch.capitalize()) for ch in on]
    return [
        Item(
            "alert_channels",
            "Alert channels",
            ", ".join(names) if names else "No channel connected",
            bool(names),
            CHANNELS_LINK,
            admin_only=True,
        )
    ]


def steps(db: Session) -> list[Step]:
    return [
        Step(
            "watch",
            "Choose what to watch",
            "Monitoring looks at the apps, repos and servers you add to SecFlash.",
            _watch(db),
        ),
        Step(
            "sources",
            "Connect what it reads",
            "These let SecFlash see new commits, this box and your hosting accounts.",
            _sources(db),
        ),
        Step(
            "timers",
            "Check the timers",
            "How often each check runs. The defaults are fine to start with.",
            [
                _timer(db, "threat_sync", "Threat matching", schedules.THREATS),
                _timer(db, "commit_check", "New commit check", schedules.COMMIT_POLL),
            ],
        ),
        Step(
            "alerts",
            "Choose where alerts go",
            "So you hear about a new threat or a site going down without opening SecFlash.",
            _alerts(db),
        ),
    ]


def is_finished(db: Session) -> bool:
    return get_setting(db, FINISHED_KEY) == "1"


def set_finished(db: Session, finished: bool) -> None:
    set_setting(db, FINISHED_KEY, "1" if finished else "")
