"""Create, find and rate-limit MCP tokens. A token is "sfm_" + 43 random characters; only its
SHA-256 hash is stored, and it may expire. What each tool does for it (Allow, Ask first,
Block) comes from app.services.mcp_permissions. A token may start at most SCANS_PER_HOUR scans
and add at most ADDS_PER_HOUR apps an hour, so a looping client can't flood the queue, and check
at most FILE_CHECKS_PER_MINUTE files and PACKAGE_CHECKS_PER_MINUTE packages a minute, and make
PACKAGE_CALLS_PER_MINUTE check_packages calls a minute (one per install command).

Uses: app.models (McpToken, Event), app.services.mcp_permissions.
Used by: app.routes.mcp_tokens, app.mcp_server, app.mcptools.
"""

import hashlib
import secrets
from collections.abc import Mapping
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Event, McpToken
from app.services.mcp_permissions import normalize

SCANS_PER_HOUR = 5
ADDS_PER_HOUR = 10
# check_file and check_package run on every edit, so their cap is per minute: high enough for an
# agent at work, low enough that a looping client can't keep the API busy.
FILE_CHECKS_PER_MINUTE = 30
PACKAGE_CHECKS_PER_MINUTE = 20
# check_packages takes a whole install command (up to 25 packages) in one call.
PACKAGE_CALLS_PER_MINUTE = 20


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(
    db: Session,
    name: str,
    scope: str = "read",
    expires_in_days: int | None = None,
    tools: list[str] | None = None,
    modes: Mapping[str, str] | None = None,
    *,
    created_by: int,
) -> tuple[McpToken, str]:
    """A token for the person `created_by` (it can never do more than they may). Returns the row
    and the plain token, which is shown once and never stored. Without
    expires_in_days the token works until it is revoked. A custom token takes `modes` (or the
    short form `tools`: those Allow, the rest Block). ValueError for an unknown tool or mode."""
    scope, stored = normalize(scope, modes, tools)
    plain = "sfm_" + secrets.token_urlsafe(32)
    row = McpToken(
        name=name.strip()[:120] or "MCP client",
        token_hash=hash_token(plain),
        prefix=plain[:8],
        scope=scope,
        modes=stored,
        created_by=created_by,
        expires_at=utcnow() + timedelta(days=expires_in_days) if expires_in_days else None,
    )
    db.add(row)
    db.flush()
    return row, plain


def find_token(db: Session, plain: str) -> McpToken | None:
    if not plain.startswith("sfm_"):
        return None
    row = db.scalar(select(McpToken).where(McpToken.token_hash == hash_token(plain)))
    if row is None or row.revoked_at is not None:
        return None
    if row.expires_at is not None and row.expires_at <= utcnow():
        return None
    return row


def count_mcp_events(
    db: Session, token_id: int, kind: str, within: timedelta = timedelta(hours=1)
) -> int:
    """How many `kind` events (scan_started, app_added, file_checked) this token logged within
    the window, by default the last hour."""
    since = utcnow() - within
    return (
        db.scalar(
            select(func.count())
            .select_from(Event)
            .where(
                Event.kind == kind,
                Event.actor == "mcp",
                Event.at >= since,
                Event.data["token_id"].as_integer() == token_id,
            )
        )
        or 0
    )
