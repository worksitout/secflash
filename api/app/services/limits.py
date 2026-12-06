"""Plan limits: how many apps, reports a day and people an install may have, how long it may keep
raw data, and whether attack-style checks run at all. Stored as one settings row that only the
management API writes (app.routes.manage); unset means no limit, which is every self-hosted
install. Every path that adds an app, starts a report, invites someone or sets retention asks here.

Uses: app.models, app.services.settings, core.cloud_mode. Used by: app.main (the refusal's HTTP
answer), app.routes (apps, app_copies, users, auth, limits, manage), app.mcptools.apps,
app.services (scans, retention, uploads).
"""

import json
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Invite, Scan, User
from app.services.settings import get_setting, set_setting
from core import cloud_mode

KEY = "plan_limits"
STARTS_KEY = "plan_report_starts"
DAY = timedelta(hours=24)
NO_ATTACK_CHECKS = "Attack-style checks are not part of this plan."
_LOCK_KEY = 0x5EC_11A1


class Limits(BaseModel):
    """None: no limit. retention_days is the longest window Settings → General may pick."""

    model_config = ConfigDict(extra="forbid")

    apps: int | None = Field(default=None, ge=1)
    reports_per_day: int | None = Field(default=None, ge=1)
    team_size: int | None = Field(default=None, ge=1)
    retention_days: Literal[30, 90, 180, 365] | None = None
    # None: what the install does by default (core.cloud_mode.attack_checks_by_default).
    attack_checks: bool | None = None
    # The largest file one upload may be, in MB, when lower than the install's own setting
    # (core.config upload_max_mb); app.services.uploads asks.
    upload_mb: int | None = Field(default=None, ge=1)


class Usage(BaseModel):
    apps: int
    reports_today: int
    people: int


class LimitReached(Exception):
    """A plain message that names the limit, and the HTTP status a route answers with."""

    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.status = status


def get(db: Session) -> Limits:
    raw = get_setting(db, KEY)
    if not raw:
        return Limits()
    try:
        saved = json.loads(raw)
        # A field a newer version added is skipped, so a downgrade keeps the limits it knows.
        return Limits(**{k: v for k, v in saved.items() if k in Limits.model_fields})
    except (ValueError, AttributeError, ValidationError):
        # Unreadable: the tightest reading, never "no limit". The management API writes it again.
        return Limits(
            apps=1,
            reports_per_day=1,
            team_size=1,
            retention_days=30,
            attack_checks=False,
            upload_mb=1,
        )


def put(db: Session, limits: Limits) -> None:
    set_setting(db, KEY, limits.model_dump_json(exclude_none=True), secret=False)


def attack_checks_allowed(db: Session) -> bool:
    saved = get(db).attack_checks
    return cloud_mode.attack_checks_by_default() if saved is None else saved


def is_limited(db: Session) -> bool:
    """Whether anything here holds this install back (the Settings block shows only then)."""
    limits = get(db)
    numbers = (
        limits.apps,
        limits.reports_per_day,
        limits.team_size,
        limits.retention_days,
        limits.upload_mb,
    )
    return any(n is not None for n in numbers) or not attack_checks_allowed(db)


def usage(db: Session) -> Usage:
    return Usage(apps=_apps(db), reports_today=_reports(db), people=_people(db))


def check_app(db: Session) -> None:
    """Before an app is added. Previews don't count: they are short-lived copies of an app that
    does. Pending and paused apps count."""
    limit = get(db).apps
    if limit is not None and _locked(db) and _apps(db) >= limit:
        raise LimitReached(f"This plan allows {_count(limit, 'app')}.")


def check_attack_checks(db: Session) -> None:
    """Before a report with an attack-style check is queued, whatever started it."""
    if not attack_checks_allowed(db):
        raise LimitReached(NO_ATTACK_CHECKS)


def count_report(db: Session) -> None:
    """Right before a report is queued, whatever started it: refuses at the limit, else counts
    this one. Every scan counts, re-checks and scheduled ones too, over the last 24 hours; the
    start times are kept apart from the scans, so deleting a report doesn't give its place back."""
    limit = get(db).reports_per_day
    if limit is None or not _locked(db):
        return
    if _reports(db) >= limit:
        raise LimitReached(f"This plan allows {_count(limit, 'report')} a day.", 429)
    started = [*_starts(db), utcnow()]
    set_setting(db, STARTS_KEY, json.dumps([t.isoformat() for t in started]), secret=False)


def check_person(db: Session, *, joining: bool = False) -> None:
    """Before an invite link is made (an unused link holds a place) or, with joining, before its
    account is: the link then gives up the place it held."""
    limit = get(db).team_size
    if limit is None or not _locked(db):
        return
    taken = _people(db) - (1 if joining else 0)
    if taken >= limit:
        raise LimitReached(
            f"This plan allows {_count(limit, 'person', 'people')}, counting invite links not "
            "used yet."
        )


def check_retention(db: Session, days: int | None) -> None:
    limit = get(db).retention_days
    if limit is not None and (days is None or days > limit):
        raise LimitReached(f"This plan keeps raw data {limit} days at most.")


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _locked(db: Session) -> bool:
    """One count-then-add at a time, so two requests at the edge can't both get through."""
    db.execute(select(func.pg_advisory_xact_lock(_LOCK_KEY)))
    return True


def _apps(db: Session) -> int:
    rows = select(func.count()).select_from(App).where(App.parent_id.is_(None))
    return int(db.scalar(rows) or 0)


def _starts(db: Session) -> list[datetime]:
    """When the reports of the last 24 hours started, as count_report wrote them down."""
    try:
        times = [datetime.fromisoformat(t) for t in json.loads(get_setting(db, STARTS_KEY, "[]"))]
    except (ValueError, TypeError):
        return []
    since = utcnow() - DAY
    return [t for t in times if t >= since]


def _reports(db: Session) -> int:
    """The larger of the scans still there and the starts written down: the first is right
    before a limit was ever set, the second once reports were deleted."""
    rows = select(func.count()).select_from(Scan).where(Scan.created_at >= utcnow() - DAY)
    return max(int(db.scalar(rows) or 0), len(_starts(db)))


def _people(db: Session) -> int:
    users = db.scalar(select(func.count()).select_from(User)) or 0
    open_links = db.scalar(
        select(func.count())
        .select_from(Invite)
        .where(Invite.used_at.is_(None), Invite.expires_at > utcnow())
    )
    return int(users) + int(open_links or 0)
