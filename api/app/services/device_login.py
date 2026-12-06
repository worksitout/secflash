"""Sign in with the browser for the secflash command and the VS Code add-on (RFC 8628's device
flow, against this SecFlash). The tool starts a sign-in and gets a long device code (it polls
with it) and a short user code (XXXX-XXXX, no vowels, no 0/O/1/I) the person opens or types at
/device. A logged-in person (two-factor done, the same people who may make a token on the MCP
page) allows or denies it there. Allowing stores who allowed it and nothing secret: the token is
made at the tool's next poll, as an "Editor and installs" (checks) token of that person with no
danger-zone switch and no expiry (the MCP page's default), handed over once, and the sign-in is
then spent. Both codes are stored as SHA-256 hashes; the token's plain text is never stored or
logged. Starting is limited per address (app.security.ratelimit); polling faster than the
interval answers slow_down and adds 5 seconds.

Uses: app.models (DeviceLogin, McpToken, User), app.services (mcp_tokens, mcp_permissions,
events, actor), app.security.ratelimit, core.config.
Used by: app.routes.device_login.
"""

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import DeviceLogin, User
from app.security import ratelimit
from app.services.actor import person_name
from app.services.events import log_event
from app.services.mcp_permissions import summary
from app.services.mcp_tokens import create_token, hash_token
from core.config import get_settings

TTL = timedelta(minutes=10)
INTERVAL = 5  # seconds between polls
SLOW_DOWN_STEP = 5  # added to the interval when a tool polls too fast (RFC 8628 3.5)
MAX_INTERVAL = 60
# A poll this much early still counts as on time: timers on a busy laptop fire a little early.
EARLY_GRACE = timedelta(milliseconds=800)
# 20 consonants: nothing that reads as a word, nothing mixed up when typed (no 0/O, 1/I).
ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"
CODE_LEN = 8
SCOPE = "checks"  # Editor and installs: only check_file, check_package and check_packages
CLIENTS: dict[str, str] = {"cli": "secflash CLI", "vscode": "VS Code"}

Client = Literal["cli", "vscode"]
PollError = Literal["authorization_pending", "slow_down", "access_denied", "expired_token"]


class Refused(Exception):
    """A sign-in can't be started (too many from this address)."""


@dataclass
class Started:
    device_code: str
    user_code: str  # shown as XXXX-XXXX
    verify_url: str
    expires_in: int
    interval: int


@dataclass
class Granted:
    token: str
    server_url: str


@dataclass
class Waiting:
    """Not now: why, and the seconds the tool must wait before it polls again."""

    error: PollError
    interval: int


def base_url() -> str:
    return get_settings().secflash_base_url.rstrip("/")


def normalize_code(text: str) -> str:
    """A typed user code as stored: capitals, no dash or spaces ("bcdf-ghjk" → "BCDFGHJK")."""
    return "".join(c for c in text.upper() if c.isalnum())


def show_code(code: str) -> str:
    return f"{code[:4]}-{code[4:]}"


def _new_user_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))


def clean_name(name: str | None) -> str:
    """The computer's name the tool sent, printable and short (it is shown and goes in the
    token's name)."""
    text = "".join(c for c in (name or "") if c.isprintable())
    return " ".join(text.split())[:60]


def token_name(row: DeviceLogin) -> str:
    what = CLIENTS.get(row.client, "SecFlash tool")
    return f"{what} on {row.name}" if row.name else what


def start(db: Session, client: Client, name: str | None, ip: str) -> Started:
    """A new sign-in. Refused when this address started too many lately."""
    if ratelimit.device_starts_locked(db, ip):
        raise Refused("Too many sign-ins from this address. Try again in 15 minutes.")
    ratelimit.record_device_start(db, ip)
    now = utcnow()
    db.execute(delete(DeviceLogin).where(DeviceLogin.expires_at <= now))
    device_code = secrets.token_urlsafe(32)
    taken = True
    while taken:  # a live code is never handed out twice (also a spent one, until it expires)
        user_code = _new_user_code()
        taken = (
            db.scalar(
                select(DeviceLogin.id).where(DeviceLogin.user_code_hash == hash_token(user_code))
            )
            is not None
        )
    db.add(
        DeviceLogin(
            device_hash=hash_token(device_code),
            user_code_hash=hash_token(user_code),
            client=client,
            name=clean_name(name),
            ip=ip[:64],
            created_at=now,
            expires_at=now + TTL,
            interval=INTERVAL,
            status="pending",
        )
    )
    db.flush()
    shown = show_code(user_code)
    return Started(
        device_code=device_code,
        user_code=shown,
        verify_url=f"{base_url()}/device?code={shown}",
        expires_in=int(TTL.total_seconds()),
        interval=INTERVAL,
    )


def pending(db: Session, user_code: str, *, lock: bool = False) -> DeviceLogin:
    """An unanswered, unexpired sign-in by its user code, or LookupError (also once answered:
    a code is never answered twice). lock: held until commit, for an answer."""
    code = normalize_code(user_code)
    row = None
    if len(code) == CODE_LEN:
        stmt = select(DeviceLogin).where(DeviceLogin.user_code_hash == hash_token(code))
        row = db.scalar(stmt.with_for_update() if lock else stmt)
    if row is None or row.status != "pending" or row.expires_at <= utcnow():
        raise LookupError("This code has expired, was already used, or is wrong.")
    return row


def approve(db: Session, row: DeviceLogin, user: User) -> None:
    row.status = "approved"
    row.user_id = user.id
    row.decided_at = utcnow()
    log_event(
        db,
        "device_login_allowed",
        f"{person_name(user)} allowed {token_name(row)} to sign in",
        actor="user",
        user=user,
        data={"client": row.client},
    )


def deny(db: Session, row: DeviceLogin, user: User) -> None:
    row.status = "denied"
    row.user_id = user.id
    row.decided_at = utcnow()
    log_event(
        db,
        "device_login_denied",
        f"{person_name(user)} denied a sign-in from {token_name(row)}",
        actor="user",
        user=user,
        data={"client": row.client},
    )


def _on_time(row: DeviceLogin, now: datetime) -> bool:
    last = row.last_polled_at
    return last is None or now - last >= timedelta(seconds=row.interval) - EARLY_GRACE


def poll(db: Session, device_code: str) -> Granted | Waiting:
    """The tool's poll: the token once (the sign-in is then spent), or why not yet / not at all.
    The row is locked, so two polls at once can't both get a token."""
    now = utcnow()
    row = db.scalar(
        select(DeviceLogin)
        .where(DeviceLogin.device_hash == hash_token(device_code))
        .with_for_update()
    )
    if row is None or row.status == "used" or row.expires_at <= now:
        return Waiting("expired_token", INTERVAL)
    if row.status == "denied":
        return Waiting("access_denied", row.interval)
    on_time = _on_time(row, now)
    row.last_polled_at = now
    if not on_time:
        row.interval = min(row.interval + SLOW_DOWN_STEP, MAX_INTERVAL)
        return Waiting("slow_down", row.interval)
    if row.status != "approved":
        return Waiting("authorization_pending", row.interval)
    owner = db.get(User, row.user_id) if row.user_id else None
    if owner is None:  # the person who allowed it is gone
        row.status = "denied"
        return Waiting("access_denied", row.interval)
    token, plain = create_token(db, token_name(row), SCOPE, created_by=owner.id)
    row.status = "used"
    row.token_id = token.id
    log_event(
        db,
        "mcp_token_added",
        f"MCP token {token.name} created by a browser sign-in ({summary(token.scope, None)})",
        actor="user",
        user=owner,
        data={"client": row.client, "token_id": token.id},
    )
    return Granted(token=plain, server_url=base_url())
