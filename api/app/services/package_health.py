"""Package health: OpenSSF Scorecard's score for the repo behind each dependency, shown in
Inventory's Dependencies list. Scorecard is an outside service, so the lookup
is off until an admin switches it on in Settings, Advanced; while it is off nothing is sent and
the scores stay hidden. The switch, when it last looked up scores, and the scores of a list of
packages with the few words shown beside them. The lookup itself is worker.jobs.threats.health.
Uses: app.models (PackageHealth), app.services (settings, events).
Used by: app.routes.scan_options, app.services.inventory, worker.jobs.threats.health.
"""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import PackageHealth, User
from app.services.events import log_event
from app.services.settings import get_setting, set_setting

SETTING = "package_health"
ON = "on"  # the only stored value: an install that never touched the switch has it off
LAST_AT = "package_health_last_at"
LOW = 4.0  # under this a score is low health (the red dot)
# Scorecard's check names (docs/checks.md in ossf/scorecard) for the four shown.
SIGNED, REVIEW, MAINTAINED, BRANCH = (
    "Signed-Releases",
    "Code-Review",
    "Maintained",
    "Branch-Protection",
)


def is_on(db: Session) -> bool:
    return get_setting(db, SETTING) == ON


def set_on(db: Session, on: bool, user: User | None = None) -> None:
    if on == is_on(db):
        return
    set_setting(db, SETTING, ON if on else "")
    state = "on" if on else "off"
    log_event(
        db, "settings_changed", f"Package health lookup turned {state}", actor="user", user=user
    )


def note_run(db: Session, at: datetime) -> None:
    set_setting(db, LAST_AT, at.isoformat())


def last_at(db: Session) -> str:
    return get_setting(db, LAST_AT) or ""


def status(db: Session) -> dict[str, Any]:
    """For the Settings card: the switch, the last lookup and how many packages have a score."""
    scored = db.scalar(
        select(func.count()).select_from(PackageHealth).where(PackageHealth.state == "scored")
    )
    return {"on": is_on(db), "last_at": last_at(db), "packages": scored or 0}


def _check(checks: dict[str, Any], name: str) -> int | None:
    value = checks.get(name)
    return value if isinstance(value, int) and value >= 0 else None


# (check, words when it scores 7 or more, words when it scores 2 or less)
NOTES = (
    (REVIEW, "reviewed", "no code review"),
    (SIGNED, "signed releases", "releases not signed"),
    (MAINTAINED, "maintained", "no recent activity"),
    (BRANCH, "", "branch not protected"),
)


def note(checks: dict[str, Any]) -> str:
    """The words beside a score: what is missing when something is, else what is good."""
    good, bad = [], []
    for name, high, low in NOTES:
        value = _check(checks, name)
        if value is None:
            continue
        if value >= 7 and high:
            good.append(high)
        elif value <= 2:
            bad.append(low)
    words = " · ".join(bad) if bad else ", ".join(good)
    return words[:1].upper() + words[1:]


SHOWN = ("scored", "not_scored", "no_repo", "unlisted")


def scores(db: Session, keys: Iterable[tuple[str, str]]) -> dict[tuple[str, str], dict[str, Any]]:
    """(ecosystem, name) to its health for the Dependencies list: the score for a scored package,
    else only its state (not_scored, no_repo, unlisted). A package not looked up yet is left out."""
    wanted = set(keys)
    if not wanted:
        return {}
    rows = db.scalars(
        select(PackageHealth).where(
            PackageHealth.state.in_(SHOWN),
            PackageHealth.name.in_({n for _, n in wanted}),
        )
    )
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        if (row.ecosystem, row.name) not in wanted:
            continue
        if row.state != "scored" or row.score is None:
            out[(row.ecosystem, row.name)] = {"state": row.state, "score": None, "repo": row.repo}
            continue
        checks = row.checks or {}
        out[(row.ecosystem, row.name)] = {
            "state": "scored",
            "score": round(row.score, 1),
            "signed_releases": _check(checks, SIGNED),
            "code_review": _check(checks, REVIEW),
            "maintained": _check(checks, MAINTAINED),
            "branch_protection": _check(checks, BRANCH),
            "note": note(checks),
            "repo": row.repo,
        }
    return out
