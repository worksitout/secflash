"""The first-run checklist on Home: the five things that make SecFlash useful (the Google key,
an alert channel, the heartbeat, a first app, a first finished report), each ticked from what is
really set up, never from a click. Hiding it is per person, kept in the settings table under a
key of their own (no table of its own); it also stops showing once every step is done.
Uses: app.models, app.services (settings, alerts), core.config. Used by: app.routes.home.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Scan, User
from app.services.alerts import CHANNELS_LINK, connected_channels
from app.services.settings import get_setting, is_set, set_setting
from core.config import get_settings


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    text: str
    done: bool
    # Where it is done in the dashboard (?integrations opens the Integrations pop-up on this page).
    href: str
    # Only an admin can do it (keys and integrations); a member is told so.
    admin_only: bool


def dismissed_key(user_id: int) -> str:
    return f"first_run_hidden_u{user_id}"


def steps(db: Session) -> list[Step]:
    heartbeat = is_set(db, "heartbeat_url") or bool(get_settings().heartbeat_url)
    has_app = db.scalar(select(App.id).limit(1)) is not None
    has_report = db.scalar(select(Scan.id).where(Scan.status == "done").limit(1)) is not None
    return [
        Step(
            "google_key",
            "Add a Google key",
            "Speed tests and real-user speed data use Google's PageSpeed Insights and CrUX "
            "APIs with your own free key.",
            is_set(db, "google_api_key"),
            "?integrations=google",
            True,
        ),
        Step(
            "alert_channel",
            "Connect an alert channel",
            "Email, Slack, Discord, Teams, Matrix, Google Chat, ntfy, Telegram or a webhook, so "
            "you hear when an app goes down or a new critical issue shows up.",
            any(connected_channels(db).values()),
            CHANNELS_LINK,
            True,
        ),
        Step(
            "heartbeat",
            "Set up the heartbeat",
            "SecFlash pings an outside service (healthchecks.io or similar) every few minutes; "
            "if the pings stop, that service tells you the server itself is down.",
            heartbeat,
            "?integrations=heartbeat",
            True,
        ),
        Step(
            "first_app",
            "Add your first app",
            "Paste the address of a site or app you run.",
            has_app,
            "/apps",
            False,
        ),
        Step(
            "first_report",
            "Run your first report",
            "Pick the checks with New report; the report fills in live while it runs.",
            has_report,
            "/reports",
            False,
        ),
    ]


def is_hidden(db: Session, user: User) -> bool:
    return get_setting(db, dismissed_key(user.id)) == "true"


def set_hidden(db: Session, user: User, hidden: bool) -> None:
    set_setting(db, dismissed_key(user.id), "true" if hidden else "", secret=False)
