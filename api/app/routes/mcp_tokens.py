"""MCP tokens for Settings → MCP: the tool catalogue (grouped, with each preset's modes, what never
runs over MCP, what only an admin's token runs, the prompt chains for people's own agents and the
MCP address the sign-in works at), list,
create (the token is shown once, optionally expiring), set each tool to Allow, Ask first or Block
for a token, revoke, and the defaults new connections and tokens start from (MCP → Defaults:
everyone reads them, with the mix their own new token starts from; only an admin changes them).
Everyone makes and manages their own tokens; an admin sees and manages everyone's. A token can
never do more than its person: `capped` lists the tools its modes allow that a member's role
doesn't. The danger zone (three switches per token, off by default, needing an expiry date) is
set here too, by an admin only, on an existing token (app.services.mcp_danger).
Uses: app.services.mcp_tokens, app.services (mcp_permissions, mcp_danger, mcp_defaults),
app.agent_roles, app.models (McpToken, User), core.config. Used by: app.main.
"""

from datetime import datetime
from typing import Literal, cast

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import agent_roles
from app.db import get_db, utcnow
from app.deps import admin_user, current_user
from app.models import McpToken, User
from app.services import mcp_danger, mcp_defaults
from app.services import mcp_permissions as perms
from app.services.actor import person_name
from app.services.events import log_event
from app.services.mcp_tokens import create_token
from core.config import get_settings

router = APIRouter(prefix="/api/mcp-tokens", tags=["mcp"])

Access = Literal["read", "careful", "full", "checks", "custom"]
Mode = Literal["allow", "ask", "block"]
DangerId = Literal["manage", "attack", "secrets"]
# A custom map: tool → mode. Tools left out are Block.
Modes = dict[str, Mode]


class TokenOut(BaseModel):
    id: int
    name: str
    prefix: str
    # read: reads Allow, the rest Block; careful: reads Allow, the rest Ask first; full: all
    # Allow; custom: its own map.
    scope: Access
    # Every tool's mode for this token now.
    modes: Modes
    # The tools that run right away (mode allow).
    tools: list[str]
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None
    expires_at: datetime | None
    # Set for tokens made by the OAuth sign-in: they renew hourly until refresh_expires_at.
    oauth_client_id: str | None
    refresh_expires_at: datetime | None
    # The person it belongs to (None once their account is gone: it no longer works).
    created_by: int | None
    # Its person's name, or "User <id>" without one; never the email. Empty once they are gone.
    created_by_name: str
    # Whether its person is an admin now (a member's token is capped to what a member may do).
    created_by_admin: bool
    # Tools its modes allow that its person's role doesn't (a member's token): never run.
    capped: list[str]
    # The danger-zone switches that are on for it (off by default; only an admin sets them).
    danger: list[DangerId]
    # Why those switches don't count right now (no expiry date, its person is a member now);
    # empty when they do or none is on.
    danger_block: str


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scope: Access = "read"
    # Only for scope "custom": each tool's mode (left out: Block). `tools` is the short form:
    # those Allow, the rest Block.
    modes: Modes | None = Field(default=None, max_length=200)
    tools: list[str] | None = Field(default=None, max_length=200)
    # None: works until revoked.
    expires_in_days: Literal[30, 90, 365] | None = None


class TokenCreated(TokenOut):
    token: str  # shown once


class TokenUpdate(BaseModel):
    scope: Access
    modes: Modes | None = Field(default=None, max_length=200)
    tools: list[str] | None = Field(default=None, max_length=200)
    # The danger-zone switches to leave on (admins only). Left out: unchanged.
    danger: list[DangerId] | None = Field(default=None, max_length=10)
    # With a danger-zone switch on: the token expires this many days from now. Left out: the
    # expiry date it has must be at most 90 days away.
    expires_in_days: int | None = Field(default=None, ge=1, le=perms.DANGER_MAX_DAYS)


class AccessUpdate(BaseModel):
    """A mix of tool modes alone (the defaults): no danger zone, which is per token only."""

    scope: Access
    modes: Modes | None = Field(default=None, max_length=200)
    tools: list[str] | None = Field(default=None, max_length=200)


class DangerOut(BaseModel):
    id: DangerId
    label: str
    # One line that says exactly what the switch allows.
    text: str
    # The MCP tools the switch turns on.
    tools: list[str]


class ToolOut(BaseModel):
    name: str
    label: str
    # A short quiet note ("max 5 an hour"); empty when there is none.
    note: str
    # False: Allow or Block only (get_approvals).
    can_ask: bool


class PresetOut(BaseModel):
    id: Literal["read", "careful", "full", "checks"]
    label: str
    text: str
    modes: Modes


class GroupOut(BaseModel):
    id: str
    label: str
    text: str
    tools: list[ToolOut]


class AgentRoleOut(BaseModel):
    # Also the role's MCP prompt name.
    id: str
    step: str  # "1" to "6"; the pen-test specialists are "4a" to "4f"
    title: str
    job: str
    hands_on: str
    # What the person copies: the role's instructions, in the slots of agent-template.html.
    text: str


class AgentSetupOut(BaseModel):
    """A ready-to-use file that makes a client follow the chain's role by itself."""

    id: str
    client: str
    # Where it goes in the person's repo, such as .cursor/rules/secflash.mdc.
    file: str
    how: str
    text: str


class AgentChainOut(BaseModel):
    id: str
    label: str
    # One line under the chain's heading, and its docs page with the link's words.
    intro: str
    docs_path: str
    docs_label: str
    # In run order.
    roles: list[AgentRoleOut]
    # Ready-to-use files per client; empty for a chain that has none.
    setup: list[AgentSetupOut]


class CatalogueOut(BaseModel):
    groups: list[GroupOut]
    presets: list[PresetOut]
    read_tools: list[str]
    # What no token can do over MCP, whatever is set (shown locked).
    never: list[str]
    # The danger zone: each a switch per token, off by default, set by an admin. A token with
    # any on must expire within danger_max_days (danger_default_days is the suggestion).
    danger: list[DangerOut]
    danger_max_days: int
    danger_default_days: int
    # Tools only an admin's token runs, and tools with a part only an admin's token may use.
    admin_tools: list[str]
    admin_parts: dict[str, str]
    # Prompt chains people give their own agent (MCP → Agent prompts).
    chains: list[AgentChainOut]
    # The MCP address from SECFLASH_BASE_URL: the one the OAuth sign-in works at.
    mcp_url: str


class AccessOut(BaseModel):
    scope: Access
    # Every tool's mode.
    modes: Modes


class DefaultsOut(AccessOut):
    # Plain words: "read only", "careful", "custom (7 allowed, 2 ask first)".
    summary: str
    # What a new token or sign-in of the person asking starts from: the defaults, with the
    # admin-only tools blocked for a member.
    preselect: AccessOut


def _access(scope: str, modes: dict[str, str] | None) -> AccessOut:
    return AccessOut(scope=cast(Access, scope), modes=perms.modes_of(scope, modes))


def _defaults_out(db: Session, user: User) -> DefaultsOut:
    scope, modes = mcp_defaults.get_defaults(db)
    mine = mcp_defaults.for_person(scope, modes, user.is_admin)
    return DefaultsOut(
        **_access(scope, modes).model_dump(),
        summary=perms.summary(scope, modes),
        preselect=_access(*mine),
    )


def token_out(row: McpToken, owner: User | None) -> TokenOut:
    danger = perms.stored_danger(row.danger)
    return TokenOut(
        id=row.id,
        name=row.name,
        prefix=row.prefix,
        scope=cast(Access, row.scope if row.scope in perms.SCOPES else "read"),
        modes=perms.modes_of(row.scope, row.modes),
        tools=sorted(perms.allowed_tools(row.scope, row.modes)),
        created_at=row.created_at,
        last_used_at=row.last_used_at,
        revoked_at=row.revoked_at,
        expires_at=row.expires_at,
        oauth_client_id=row.oauth_client_id,
        refresh_expires_at=row.refresh_expires_at,
        created_by=row.created_by,
        created_by_name=person_name(owner) if owner else "",
        created_by_admin=bool(owner and owner.is_admin),
        capped=sorted(perms.capped_tools(row.scope, row.modes, bool(owner and owner.is_admin))),
        danger=cast(list[DangerId], danger),
        danger_block=mcp_danger.block_reason(row, owner) if danger else "",
    )


def _out(db: Session, row: McpToken) -> TokenOut:
    return token_out(row, db.get(User, row.created_by) if row.created_by else None)


def _get(db: Session, token_id: int, user: User) -> McpToken:
    """A token the person may manage: their own, or any for an admin (others' look missing)."""
    row = db.get(McpToken, token_id)
    if row is None or not (user.is_admin or row.created_by == user.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such token")
    return row


@router.get("/catalogue", response_model=CatalogueOut)
def catalogue(_: User = Depends(current_user)) -> CatalogueOut:
    base = get_settings().secflash_base_url.rstrip("/")
    return CatalogueOut.model_validate(
        {**perms.catalogue(), "chains": agent_roles.chains_out(), "mcp_url": f"{base}/api/mcp"}
    )


@router.get("/defaults", response_model=DefaultsOut)
def read_defaults(db: Session = Depends(get_db), user: User = Depends(current_user)) -> DefaultsOut:
    """The mix new connections and tokens start from (read only until an admin changes it)."""
    return _defaults_out(db, user)


@router.put("/defaults", response_model=DefaultsOut)
def set_defaults(
    body: AccessUpdate, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> DefaultsOut:
    """Admins only. What new connections and tokens start from; existing ones keep theirs."""
    try:
        scope, modes = mcp_defaults.set_defaults(db, body.scope, body.modes, body.tools)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    what = perms.summary(scope, modes)
    log_event(
        db, "mcp_defaults_changed", f"MCP defaults for new connections set to {what}", actor="user"
    )
    db.commit()
    return _defaults_out(db, user)


@router.get("", response_model=list[TokenOut])
def list_tokens(
    db: Session = Depends(get_db), user: User = Depends(current_user)
) -> list[TokenOut]:
    """Your tokens; an admin sees everyone's."""
    stmt = select(McpToken).order_by(McpToken.id.desc())
    if not user.is_admin:
        stmt = stmt.where(McpToken.created_by == user.id)
    return [_out(db, r) for r in db.scalars(stmt)]


@router.post("", response_model=TokenCreated, status_code=201)
def new_token(
    body: TokenCreate, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> TokenCreated:
    try:
        row, plain = create_token(
            db,
            body.name,
            body.scope,
            body.expires_in_days,
            body.tools,
            body.modes,
            created_by=user.id,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    what = perms.summary(row.scope, row.modes)
    log_event(db, "mcp_token_added", f"MCP token {row.name} created ({what})", actor="user")
    db.commit()
    return TokenCreated(**token_out(row, user).model_dump(), token=plain)


@router.patch("/{token_id}", response_model=TokenOut)
def set_access(
    token_id: int,
    body: TokenUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> TokenOut:
    """Set what a token may do. Its danger-zone switches, and the expiry date they need, change
    only here and only for an admin: no MCP tool reaches this route, which takes the dashboard's
    session cookie, never a token."""
    row = _get(db, token_id, user)
    try:
        row.scope, row.modes = perms.normalize(body.scope, body.modes, body.tools)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    what = perms.summary(row.scope, row.modes)
    log_event(db, "mcp_token_changed", f"MCP token {row.name} set to {what}", actor="user")
    if body.danger is not None or body.expires_in_days is not None:
        owner = db.get(User, row.created_by) if row.created_by else None
        picked: list[str] = perms.stored_danger(row.danger)
        if body.danger is not None:
            picked = [str(d) for d in body.danger]
        try:
            mcp_danger.set_danger(db, row, owner, picked, body.expires_in_days, by=user)
        except mcp_danger.DangerRefused as exc:
            db.rollback()
            raise HTTPException(exc.status, str(exc)) from exc
    db.commit()
    return _out(db, row)


@router.delete("/{token_id}", status_code=204)
def revoke(
    token_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> None:
    row = _get(db, token_id, user)
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        log_event(db, "mcp_token_revoked", f"MCP token {row.name} revoked", actor="user")
    db.commit()
