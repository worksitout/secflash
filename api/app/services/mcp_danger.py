"""The rules of the MCP danger zone (owner decision 2026-11-11): three
permissions a token holds only when an admin switched them on for it in the dashboard (manage
apps and servers, start attack-style checks, set keys write-only; app.services.mcp_permissions
.DANGER). Here: who may switch them and the expiry date they need (set_danger), why a token's
switches don't count right now (block_reason: an OAuth sign-in, no expiry date, a member's
token), which apps an attack-style check may run on over MCP (attack_refusal: open, and never
one added or approved over MCP until an admin confirmed it in the dashboard), the hourly caps,
and the one way every danger-zone action is written to the log (log_danger: the token's name,
the action and the target, never a secret).

Uses: app.models (App, Event, McpToken, User), app.services (app_gate, events, mcp_permissions).
Used by: app.routes.mcp_tokens, app.services (mcp_oauth, app_state, trash), app.mcptools
(common, danger).
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Event, McpToken, User
from app.services import app_gate
from app.services.events import log_event
from app.services.mcp_permissions import (
    DANGER_LABELS,
    DANGER_MAX_DAYS,
    clean_danger,
    danger_summary,
    stored_danger,
)

# Per token, per hour. Attack-style checks also count toward the token's scans an hour.
PER_HOUR = {"manage": 20, "attack": 2, "secrets": 10}
# The dashboard's warning before an attack-style check, in one sentence.
ATTACK_WARNING = (
    "This sends real attacks or heavy traffic: only point it at systems you own or are clearly "
    "authorized to test. The responsibility is the SecFlash owner's, per the terms."
)
WHERE = "MCP → Connect → Tokens, then Permissions on this token"


class DangerRefused(ValueError):
    """Why a token's danger zone can't be set that way; `status` is the HTTP answer."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


def block_reason(row: McpToken, owner: User | None) -> str:
    """Why this token's danger-zone switches don't count right now; empty when they do. Checked
    on every call, so a token an admin's demotion or a lost expiry date left behind stops."""
    if row.oauth_client_id:
        return "it signed in with OAuth, which renews itself and has no fixed end"
    if row.expires_at is None:
        return "it has no expiry date"
    if owner is None or not owner.is_admin:
        return "it belongs to a member, and these are admins only"
    return ""


def set_danger(
    db: Session,
    row: McpToken,
    owner: User | None,
    picked: list[str],
    expires_in_days: int | None,
    *,
    by: User,
) -> bool:
    """Set a token's danger-zone switches from the dashboard (never over MCP: no tool calls
    this). Only an admin, only on an admin's hand-made token that still works, and with any
    switch on the token must expire within DANGER_MAX_DAYS: expires_in_days sets that date, else
    the date it has must do. Returns whether anything changed; DangerRefused says why not."""
    try:
        new = clean_danger(picked)
    except ValueError as exc:
        raise DangerRefused(str(exc)) from exc
    old = stored_danger(row.danger)
    if new == old and expires_in_days is None:
        return False
    if not by.is_admin:
        raise DangerRefused("Only an admin sets danger-zone permissions.", 403)
    now = utcnow()
    if row.revoked_at is not None or (row.expires_at is not None and row.expires_at <= now):
        raise DangerRefused("This token no longer works. Make a new one.", 409)
    if not new:
        if expires_in_days is not None:
            raise DangerRefused("An expiry date is set here only with a danger-zone permission.")
    else:
        if row.oauth_client_id:
            raise DangerRefused(
                "Danger-zone permissions are for tokens made here, not OAuth sign-ins: a "
                "sign-in renews itself and has no fixed end. Make a token for this client."
            )
        if owner is None or not owner.is_admin:
            raise DangerRefused(
                "This token belongs to a member. Danger-zone permissions are for an admin's token."
            )
        latest = now + timedelta(days=DANGER_MAX_DAYS)
        if expires_in_days is not None:
            if not 1 <= expires_in_days <= DANGER_MAX_DAYS:
                raise DangerRefused(f"The expiry is 1 to {DANGER_MAX_DAYS} days from now.")
            row.expires_at = now + timedelta(days=expires_in_days)
        elif row.expires_at is None or row.expires_at > latest:
            raise DangerRefused(
                "A token with danger-zone permissions needs an expiry date, at most "
                f"{DANGER_MAX_DAYS} days from now."
            )
    row.danger = new
    ends = f"; expires {row.expires_at:%Y-%m-%d}" if new and row.expires_at else ""
    log_event(
        db,
        "mcp_token_changed",
        f"MCP token {row.name} danger zone set to: {danger_summary(new)}{ends}",
        actor="user",
        data={"token_id": row.id, "danger": new},
    )
    return True


def used(db: Session, token_id: int, permission: str) -> int:
    """How many danger-zone actions of this permission the token logged in the last hour."""
    since = utcnow() - timedelta(hours=1)
    return (
        db.scalar(
            select(func.count())
            .select_from(Event)
            .where(
                Event.actor == "mcp",
                Event.at >= since,
                Event.data["token_id"].as_integer() == token_id,
                Event.data["danger"].as_string() == permission,
            )
        )
        or 0
    )


def log_danger(
    db: Session,
    kind: str,
    message: str,
    *,
    token: tuple[int, str],
    permission: str,
    target: str,
    app_id: int | None = None,
    data: dict[str, Any] | None = None,
) -> Event:
    """Write one danger-zone action to the log: what was done, to what, by which token. `target`
    and `data` name things (an app, a host, a key's name), never a secret's value."""
    token_id, token_name = token
    return log_event(
        db,
        kind,
        f"{message} over MCP ({token_name}, danger zone: {DANGER_LABELS[permission].lower()})",
        app_id=app_id,
        actor="mcp",
        data={"token_id": token_id, "danger": permission, "target": target, **(data or {})},
    )


def attack_refusal(db: Session, app: App) -> str | None:
    """Why an attack-style check can't start on this app over MCP, or None when it can: the app
    must be open (active, not pending, paused, archived or in Trash, its domain verified where
    that is required) and its place here must come from a person in the dashboard. An app added
    over MCP counts only once an admin approved it in the dashboard, and one approved over MCP
    only once an admin confirmed that there (MCP → Approvals)."""
    closed = app_gate.refusal(db, app)
    if closed:
        return closed
    if app.approved_via == "mcp":
        return (
            "it was approved over MCP; an admin has to confirm it in the dashboard first "
            "(MCP → Approvals)"
        )
    if app.added_via == "mcp" and app.approved_via != "dashboard":
        return "it was added over MCP and never approved in the dashboard"
    return None
