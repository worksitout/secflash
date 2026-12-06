"""Ask first for MCP tools. A call to a tool set to Ask first doesn't run: it is stored as a
pending request (tool, arguments, token, time), the owner is told (an in-app alert, which also
goes out through the connected channels), and the assistant gets a "waiting" answer with the
request's id. A person approves it in the dashboard (MCP → Approvals): it then runs as the token,
with the same hourly limits, rules and Activity logging as a direct call (attack checks are still
never tools, and apps added still wait as pending), and the result is kept. Only an admin answers,
and the call still runs with the token's person's limits: a member's token can't get an admin-only
tool run by having an admin approve it. The assistant
collects the outcome once, by repeating the same call or with get_approvals. Unanswered requests
expire after APPROVAL_TTL; a token may have at most MAX_PENDING waiting at a time.

Uses: mcp (auth context, ToolError), app.db, app.models, app.services (mcp_permissions,
mcp_oauth, alerts, alert_texts, events). Used by: app.mcp_server, app.mcptools.approvals,
app.routes.mcp_approvals.
"""

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import timedelta
from functools import cache
from typing import TYPE_CHECKING, Any

import anyio
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import Alert, McpApproval, McpToken, User
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.events import log_event
from app.services.mcp_permissions import ADMIN_TOOLS, TOOLS, modes_of

if TYPE_CHECKING:
    from mcp.server.mcpserver import MCPServer

log = logging.getLogger(__name__)

APPROVAL_TTL = timedelta(hours=24)
MAX_PENDING = 20  # per token, so a looping client can't bury the owner in requests
RESULT_LIMIT = 500_000  # characters of JSON kept per result
OPEN = ("pending", "running")
ANSWERED = ("done", "failed", "denied")


class ApprovalClosed(Exception):
    """The request can't be answered any more (already answered, expired, token gone)."""


@dataclass
class Waiting:
    """The answer for the assistant while the owner hasn't said yes or no."""

    message: str
    data: dict[str, Any]


@dataclass
class Outcome:
    """An approved call's result, collected by repeating the call."""

    result: Any


def call_hash(tool: str, arguments: dict[str, Any]) -> str:
    raw = json.dumps([tool, arguments], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def expire_old(db: Session) -> None:
    db.execute(
        update(McpApproval)
        .where(McpApproval.status == "pending", McpApproval.expires_at <= utcnow())
        .values(status="expired")
    )


def _when(row: McpApproval) -> str:
    return row.expires_at.strftime("%Y-%m-%d %H:%M UTC")


def waiting(row: McpApproval, can_check: bool) -> Waiting:
    then = (
        f"Ask again later with the same call, or call get_approvals with approval_id {row.id}."
        if can_check
        else "Ask again later with the same call."
    )
    message = (
        f"Not run yet. Waiting for the owner to approve this in SecFlash: MCP → Approvals "
        f"(approval {row.id}, open until {_when(row)}). {then}"
    )
    return Waiting(
        message=message,
        data={
            "status": "waiting_for_approval",
            "approval_id": row.id,
            "tool": row.tool,
            "expires_at": row.expires_at.isoformat(),
            "message": message,
        },
    )


def _collect(db: Session, row: McpApproval) -> Outcome:
    """Hand an answered request's outcome to the assistant, once."""
    row.collected_at = utcnow()
    db.flush()
    if row.status == "done":
        return Outcome(row.result)
    if row.status == "denied":
        raise ToolError(
            f"The owner denied this request in SecFlash (approval {row.id}), so it didn't run."
        )
    raise ToolError(f"The owner approved it (approval {row.id}), but it failed: {row.error}")


def ask(
    db: Session,
    token_id: int,
    token_name: str,
    tool: str,
    arguments: dict[str, Any],
    can_check: bool,
) -> Waiting | Outcome:
    """An Ask first call: the waiting answer (a new request, or the open one for the same call),
    or the outcome of the same call answered since and not collected yet."""
    expire_old(db)
    h = call_hash(tool, arguments)
    row = db.scalar(
        select(McpApproval)
        .where(
            McpApproval.token_id == token_id,
            McpApproval.call_hash == h,
            McpApproval.collected_at.is_(None),
            McpApproval.status.in_(OPEN + ANSWERED),
        )
        .order_by(McpApproval.id.desc())
        .limit(1)
    )
    if row is not None:
        return waiting(row, can_check) if row.status in OPEN else _collect(db, row)
    open_now = (
        db.scalar(
            select(func.count())
            .select_from(McpApproval)
            .where(McpApproval.token_id == token_id, McpApproval.status == "pending")
        )
        or 0
    )
    if open_now >= MAX_PENDING:
        raise ToolError(
            f"This token already has {MAX_PENDING} requests waiting for the owner's approval. "
            "Wait until they are answered."
        )
    now = utcnow()
    row = McpApproval(
        token_id=token_id,
        tool=tool,
        arguments=arguments,
        call_hash=h,
        status="pending",
        created_at=now,
        expires_at=now + APPROVAL_TTL,
    )
    db.add(row)
    db.flush()
    log_event(
        db,
        "mcp_approval_asked",
        f"{token_name} asked to run {tool}; waits for approval",
        actor="mcp",
        data={"token_id": token_id, "approval_id": row.id, "tool": tool},
    )
    if "mcp_approval" in enabled_kinds(db):
        title, message = render(db, "mcp_approval", agent=token_name, tool=tool)
        alert = create_alert(db, "mcp_approval", title, message, link="/settings/mcp?tab=approvals")
        row.alert_id = alert.id
    return waiting(row, can_check)


def for_token(db: Session, token_id: int, approval_id: int) -> McpApproval:
    """One of this token's requests, or ToolError (another token's requests stay hidden)."""
    expire_old(db)
    row = db.get(McpApproval, approval_id)
    if row is None or row.token_id != token_id:
        raise ToolError(f"No approval request {approval_id} for this token.")
    return row


def _seen(db: Session, row: McpApproval) -> None:
    if row.alert_id is not None:
        db.execute(
            update(Alert)
            .where(Alert.id == row.alert_id, Alert.seen_at.is_(None))
            .values(seen_at=utcnow())
        )


def _token_works(tok: McpToken | None) -> bool:
    if tok is None or tok.revoked_at is not None:
        return False
    # An OAuth token's expires_at is its hourly access token; the connection ends with the
    # refresh token.
    ends = tok.refresh_expires_at if tok.oauth_client_id else tok.expires_at
    return ends is None or ends > utcnow()


def _open_row(db: Session, approval_id: int) -> McpApproval:
    expire_old(db)
    row = db.scalar(select(McpApproval).where(McpApproval.id == approval_id).with_for_update())
    if row is None:
        raise LookupError("no such request")
    if row.status == "expired":
        raise ApprovalClosed("This request expired before anyone answered it.")
    if row.status != "pending":
        raise ApprovalClosed("This request was already answered.")
    return row


def deny(db: Session, approval_id: int, user_id: int) -> McpApproval:
    _check_approver(db, user_id)
    row = _open_row(db, approval_id)
    row.status = "denied"
    row.decided_at = utcnow()
    row.decided_by = user_id
    _seen(db, row)
    tok = db.get(McpToken, row.token_id)
    log_event(
        db,
        "mcp_approval_denied",
        f"Denied {row.tool} for {tok.name if tok else 'a revoked token'}",
        actor="user",
        data={"token_id": row.token_id, "approval_id": row.id},
    )
    return row


@cache
def _server() -> "MCPServer":
    """The MCP server whose tools an approved call runs (the same tools /api/mcp serves)."""
    from app.mcp_server import build_server  # the server imports this module

    return build_server()


@dataclass
class Claimed:
    access: AccessToken
    tool: str
    arguments: dict[str, Any]


class NotAnAdmin(Exception):
    """Only an admin answers Ask first requests."""


def _check_approver(db: Session, user_id: int) -> None:
    approver = db.get(User, user_id)
    if approver is None or not approver.is_admin:
        raise NotAnAdmin("Only an admin can answer Ask first requests.")


def _claim(db: Session, approval_id: int, user_id: int) -> Claimed | None:
    """Mark the request running and return what to run, as which token; None when it closed as
    failed because the token can't make the call any more."""
    from app.services.mcp_oauth import access_token_for  # mcp_oauth imports the server's types

    _check_approver(db, user_id)
    row = _open_row(db, approval_id)
    row.decided_at = utcnow()
    row.decided_by = user_id
    _seen(db, row)
    tok = db.get(McpToken, row.token_id)
    owner = db.get(User, tok.created_by) if tok is not None and tok.created_by else None
    why = ""
    if tok is None or not _token_works(tok):
        why = "the token was revoked or has expired"
    elif owner is None:
        why = "the person who made the token no longer has an account"
    elif modes_of(tok.scope, tok.modes).get(row.tool) not in ("allow", "ask"):
        why = f"the token's {row.tool} is set to Block now"
    elif row.tool in ADMIN_TOOLS and not owner.is_admin:
        why = f"the token belongs to a member, and {row.tool} is admins only"
    name = tok.name if tok else "a revoked token"
    if why:
        row.status = "failed"
        row.error = f"Not run: {why}."
        log_event(
            db,
            "mcp_approval_approved",
            f"Approved {row.tool} for {name}, but it didn't run: {why}",
            actor="user",
            data={"token_id": row.token_id, "approval_id": row.id},
        )
        return None
    assert tok is not None and owner is not None
    row.status = "running"
    log_event(
        db,
        "mcp_approval_approved",
        f"Approved {row.tool} for {name}",
        actor="user",
        data={"token_id": row.token_id, "approval_id": row.id},
    )
    # Runs as the token and its person, with their role now (not the approver's).
    return Claimed(access_token_for(tok, "", owner), row.tool, dict(row.arguments or {}))


async def run_in_db[T](fn: Any, *args: Any) -> T:
    def go() -> T:
        with get_sessionmaker()() as db:
            out: T = fn(db, *args)
            db.commit()
            return out

    return await anyio.to_thread.run_sync(go)


def _plain_error(tool: str, exc: Exception) -> str:
    text = str(exc)
    prefix = f"Error executing tool {tool}: "
    return text[len(prefix) :] if text.startswith(prefix) else text


async def approve(approval_id: int, user_id: int) -> None:
    """Approve and run the call as its token now (it only queues work, like a direct call), then
    keep the result. LookupError / ApprovalClosed when it can't be answered."""
    claimed: Claimed | None = await run_in_db(_claim, approval_id, user_id)
    if claimed is None:
        return
    server = _server()
    tool = server._tool_manager.get_tool(claimed.tool)
    status, result, error = "failed", None, None
    ctx = auth_context_var.set(AuthenticatedUser(claimed.access))
    try:
        if tool is None:
            error = f"{claimed.tool} isn't an MCP tool any more."
        else:
            raw = await tool.run(claimed.arguments, Context(mcp_server=server))
            result = json.loads(json.dumps(raw, default=str))
            status = "done"
    except ToolError as exc:  # also UnexpectedToolError, whose text never carries the crash
        error = _plain_error(claimed.tool, exc)
    except Exception:
        log.exception("an approved MCP call to %s crashed", claimed.tool)
        error = "SecFlash hit an error running it."
    finally:
        auth_context_var.reset(ctx)
    if result is not None and len(json.dumps(result)) > RESULT_LIMIT:
        result = {"note": "It ran, but the result was too big to keep. Read it with a get_ tool."}

    def finish(db: Session) -> None:
        done = db.get(McpApproval, approval_id)
        if done is not None:
            done.status, done.result, done.error = status, result, error

    await run_in_db(finish)


def tool_label(name: str) -> tuple[str, str, str]:
    """(label, group, note) of a tool, or empty strings for one that is gone."""
    t = TOOLS.get(name)
    return (t.label, t.group, t.note) if t else ("", "", "")
