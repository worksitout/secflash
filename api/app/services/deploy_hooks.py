"""Per-app deploy hooks: a secret address any host or CI can call after a deploy, which starts quick
checks. Tokens are stored hashed in the settings table, shown once. Only light checks run, never
an attack, at most PER_HOUR an hour per app, and none while a report is live
or for a repo-only app (no website to check).

Uses: app.models, app.services (scans, settings), core.config. Used by: app.routes.hooks, tests.
"""

import hashlib
import hmac
import secrets
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Scan
from app.services.scans import create_scan
from app.services.settings import get_setting, set_setting
from core.config import get_settings

QUICK_CHECKS = ("headers", "tls", "exposed")
PER_HOUR = 6
TRIGGER = "deploy"
LIVE = ("queued", "running", "cancelling")


class TooManyDeploys(Exception):
    pass


def key(app_id: int) -> str:
    return f"deploy_hook:{app_id}"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def is_set(db: Session, app: App) -> bool:
    return bool(get_setting(db, key(app.id)))


def create(db: Session, app: App) -> str:
    """A new token, replacing any old one. Returned once; only its hash is kept."""
    token = secrets.token_urlsafe(32)
    set_setting(db, key(app.id), _hash(token), secret=False)
    return token


def url_for(app: App, token: str) -> str:
    return f"{get_settings().secflash_base_url.rstrip('/')}/api/hooks/deploy/{app.id}/{token}"


def revoke(db: Session, app: App) -> None:
    set_setting(db, key(app.id), "", secret=False)


def matches(db: Session, app_id: int, token: str) -> bool:
    stored = get_setting(db, key(app_id))
    return bool(stored) and hmac.compare_digest(stored, _hash(token))


def run(db: Session, app: App) -> bool:
    """Start the quick checks. False when a report is already live, so nothing piles up, or the
    app has no website address (a repo-only app: its commits start the code scan instead)."""
    if not app.url:
        return False
    since = utcnow() - timedelta(hours=1)
    recent = db.scalar(
        select(func.count(Scan.id)).where(
            Scan.app_id == app.id, Scan.trigger == TRIGGER, Scan.created_at > since
        )
    )
    if (recent or 0) >= PER_HOUR:
        raise TooManyDeploys
    live = db.scalar(select(Scan.id).where(Scan.app_id == app.id, Scan.status.in_(LIVE)).limit(1))
    if live is not None:
        return False
    create_scan(db, app, trigger=TRIGGER, kinds=list(QUICK_CHECKS))
    return True
