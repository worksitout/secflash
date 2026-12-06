"""Heartbeats: the rules and the reads. A heartbeat's state (up, late, down, paused, or no ping
yet) from its pings and its timing, its ping address, whether SECFLASH_BASE_URL can be reached
from other machines, making, changing, renewing and removing one (each logged in Activity), and
taking a ping. A ping token is long and random; only its SHA-256 is stored, as with MCP tokens.

States: no ping yet (never pinged, or none since it was resumed: it never alerts), up, late (the
ping is overdue but inside the grace), down (overdue past the grace; or the job called the fail
address; or it called the start address and no success came within the grace). Paused never
alerts and pings while paused are kept.

Uses: app.models (Heartbeat, App, Project, Server), app.services.events, core.config.
Used by: app.routes.heartbeats, worker.jobs.heartbeats, app.mcptools.apps.
"""

import hashlib
import ipaddress
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Heartbeat, Project, Server, User
from app.services.events import log_event
from core.config import get_settings

PATH = "/api/hb"
TOKEN_PREFIX = "hb_"  # noqa: S105 (a prefix, not a secret)
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,80}")
EVERY_MIN, EVERY_MAX = 1, 31 * 1440  # a minute to a month
GRACE_MIN, GRACE_MAX = 1, 7 * 1440  # a minute to a week
PER_MINUTE = 120  # pings per address per minute, known token or not
PING_KINDS = ("", "start", "fail")
# Names that never reach the open internet: a tunnel, this computer, a home or office network.
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".test")


class HeartbeatInvalid(ValueError):
    """A save the page can't make; the message says why."""


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(24)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def base_url() -> str:
    return get_settings().secflash_base_url.rstrip("/")


def ping_url(token: str) -> str:
    return f"{base_url()}{PATH}/{token}"


def reachable(url: str) -> bool:
    """Whether other machines can likely reach this address: a public IP, or a name with a dot
    that isn't a local one. localhost, a tunnel's 127.0.0.1 and private addresses are not."""
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    return "." in host and not host.endswith(LOCAL_SUFFIXES) and host != "localhost"


# --- state -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Status:
    state: str  # new, up, late, down, paused
    reason: str = ""  # for down: missed, failed, unfinished
    due_at: datetime | None = None  # the next ping is due (late after it)
    down_at: datetime | None = None  # down from (or since) this moment


def status(h: Heartbeat, now: datetime) -> Status:
    if h.paused:
        return Status("paused")

    def counted(t: datetime | None) -> datetime | None:
        return t if t is not None and (h.resumed_at is None or t >= h.resumed_at) else None

    ping, fail, start = counted(h.last_ping_at), counted(h.last_fail_at), counted(h.last_start_at)
    grace = timedelta(minutes=h.grace_minutes)
    if fail is not None and (ping is None or fail >= ping):
        return Status("down", "failed", down_at=fail)
    if start is not None and (ping is None or start > ping) and now >= start + grace:
        return Status("down", "unfinished", down_at=start + grace)
    if ping is None:
        return Status("new")
    due = ping + timedelta(minutes=h.every_minutes)
    if now >= due + grace:
        return Status("down", "missed", due_at=due, down_at=due + grace)
    return Status("late" if now >= due else "up", due_at=due, down_at=due + grace)


def span(minutes: float) -> str:
    """ "1 minute", "45 minutes", "2 hours", "3 days": the biggest whole unit, rounded down."""
    m = max(int(minutes), 0)
    for size, unit in ((1440, "day"), (60, "hour")):
        if m >= size:
            n = m // size
            return f"{n} {unit}" if n == 1 else f"{n} {unit}s"
    return "1 minute" if m == 1 else f"{m} minutes"


# --- reads -------------------------------------------------------------------------------------


def visible(db: Session) -> list[Heartbeat]:
    """Every heartbeat whose project isn't in Trash, by name."""
    rows = (
        select(Heartbeat)
        .join(Project, Project.id == Heartbeat.project_id)
        .where(Project.deleted_at.is_(None))
        .order_by(Heartbeat.name, Heartbeat.id)
    )
    return list(db.scalars(rows))


def heartbeat_out(
    h: Heartbeat, now: datetime, names: dict[tuple[str, int], str] | None = None
) -> dict[str, Any]:
    st = status(h, now)
    names = names or {}
    return {
        "id": h.id,
        "name": h.name,
        "project_id": h.project_id,
        "project_name": names.get(("project", h.project_id), ""),
        "app_id": h.app_id,
        "app_name": names.get(("app", h.app_id), "") if h.app_id else "",
        "server_id": h.server_id,
        "server_name": names.get(("server", h.server_id), "") if h.server_id else "",
        "every_minutes": h.every_minutes,
        "grace_minutes": h.grace_minutes,
        "paused": h.paused,
        "state": st.state,
        "reason": st.reason,
        "due_at": st.due_at,
        "down_at": st.down_at,
        "last_ping_at": h.last_ping_at,
        "last_start_at": h.last_start_at,
        "last_fail_at": h.last_fail_at,
        "last_duration_s": h.last_duration_s,
        "pings": h.pings,
        "created_at": h.created_at,
    }


def _names(db: Session, rows: list[Heartbeat]) -> dict[tuple[str, int], str]:
    out: dict[tuple[str, int], str] = {}
    projects = {h.project_id for h in rows}
    apps = {h.app_id for h in rows if h.app_id}
    servers = {h.server_id for h in rows if h.server_id}
    if projects:
        for pid, name in db.execute(
            select(Project.id, Project.name).where(Project.id.in_(projects))
        ):
            out[("project", pid)] = name
    if apps:
        for aid, name in db.execute(select(App.id, App.name).where(App.id.in_(apps))):
            out[("app", aid)] = name
    if servers:
        for sid, name in db.execute(select(Server.id, Server.name).where(Server.id.in_(servers))):
            out[("server", sid)] = name
    return out


def overview(
    db: Session, project_id: int | None = None, app_id: int | None = None
) -> dict[str, Any]:
    """The Heartbeats page: the ping address's start, whether other machines can reach it, and
    the heartbeats (of one project, or linked to one app, when asked)."""
    rows = visible(db)
    if project_id is not None:
        rows = [h for h in rows if h.project_id == project_id]
    if app_id is not None:
        rows = [h for h in rows if h.app_id == app_id]
    now, names = utcnow(), _names(db, rows)
    base = base_url()
    return {
        "ping_base": f"{base}{PATH}/",
        "reachable": reachable(base),
        "heartbeats": [heartbeat_out(h, now, names) for h in rows],
    }


def one_out(db: Session, h: Heartbeat) -> dict[str, Any]:
    return heartbeat_out(h, utcnow(), _names(db, [h]))


# --- changes -----------------------------------------------------------------------------------


def _check(
    db: Session,
    *,
    name: str,
    project_id: int,
    app_id: int | None,
    server_id: int | None,
    every_minutes: int,
    grace_minutes: int,
) -> str:
    clean = " ".join(name.split())
    if not clean:
        raise HeartbeatInvalid("Give the heartbeat a name.")
    if not EVERY_MIN <= every_minutes <= EVERY_MAX:
        raise HeartbeatInvalid("Expected every: from 1 minute to 31 days.")
    if not GRACE_MIN <= grace_minutes <= GRACE_MAX:
        raise HeartbeatInvalid("Grace: from 1 minute to 7 days.")
    project = db.get(Project, project_id)
    if project is None or project.deleted_at is not None:
        raise HeartbeatInvalid("That project doesn't exist.")
    if app_id is not None:
        app = db.get(App, app_id)
        if app is None or app.project_id != project_id:
            raise HeartbeatInvalid("Pick an app from the same project.")
    if server_id is not None and db.get(Server, server_id) is None:
        raise HeartbeatInvalid("That server doesn't exist.")
    return clean[:120]


def create(db: Session, user: User | None, **fields: Any) -> tuple[Heartbeat, str]:
    """A new heartbeat and its token, shown once."""
    fields["name"] = _check(db, **{k: v for k, v in fields.items() if k != "paused"})
    token = new_token()
    h = Heartbeat(token_hash=hash_token(token), **fields)
    db.add(h)
    db.flush()
    log_event(db, "heartbeat_added", f"Heartbeat added: {h.name}", user=user)
    return h, token


def update(db: Session, h: Heartbeat, user: User | None, **fields: Any) -> Heartbeat:
    fields["name"] = _check(db, **{k: v for k, v in fields.items() if k != "paused"})
    if h.paused and not fields.get("paused", h.paused):
        h.resumed_at = utcnow()  # wait for a new ping: one from before the pause is old news
    for key, value in fields.items():
        setattr(h, key, value)
    db.flush()
    log_event(db, "heartbeat_changed", f"Heartbeat changed: {h.name}", user=user)
    return h


def renew_token(db: Session, h: Heartbeat, user: User | None) -> str:
    """A new ping address; the old one stops working at once."""
    token = new_token()
    h.token_hash = hash_token(token)
    db.flush()
    log_event(db, "heartbeat_new_address", f"Heartbeat got a new ping address: {h.name}", user=user)
    return token


def delete(db: Session, h: Heartbeat, user: User | None) -> None:
    name = h.name
    db.delete(h)
    db.flush()
    log_event(db, "heartbeat_deleted", f"Heartbeat deleted: {name}", user=user)


# --- pings -------------------------------------------------------------------------------------


def record_ping(db: Session, token: str, kind: str = "") -> None:
    """Take one ping. An unknown or malformed token changes nothing, and the caller answers the
    same either way, so a token can't be probed."""
    if kind not in PING_KINDS or not TOKEN_RE.fullmatch(token):
        return
    h = db.scalar(select(Heartbeat).where(Heartbeat.token_hash == hash_token(token)))
    if h is None:
        return
    now = utcnow()
    if kind == "start":
        h.last_start_at = now
    elif kind == "fail":
        h.last_fail_at = now
    else:
        start = h.last_start_at
        if start is not None and all(
            t is None or start > t for t in (h.last_ping_at, h.last_fail_at)
        ):
            h.last_duration_s = round((now - start).total_seconds(), 1)
        h.last_ping_at = now
    h.pings = (h.pings or 0) + 1
    db.commit()


class PingLimit:
    """Pings per address per minute, in memory (the api is one process). Counted before the
    token is looked at, so an unknown token costs the same as a known one. An IPv6 address counts
    by its /64, which one machine usually holds whole."""

    def __init__(self, per_minute: int = PER_MINUTE) -> None:
        self.per_minute = per_minute
        self._window = -1
        self._counts: dict[str, int] = {}
        self._lock = threading.Lock()

    @staticmethod
    def key(address: str) -> str:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return address
        if ip.version == 6:
            return str(ipaddress.ip_network(f"{ip}/64", strict=False))
        return str(ip)

    def allow(self, address: str, now: float | None = None) -> bool:
        window = int((time.monotonic() if now is None else now) // 60)
        key = self.key(address)
        with self._lock:
            if window != self._window:
                self._window, self._counts = window, {}
            self._counts[key] = self._counts.get(key, 0) + 1
            return self._counts[key] <= self.per_minute


LIMIT = PingLimit()
