"""MCP access tokens: one per client (Claude Code, Claude Desktop...). Stored as a SHA-256 hash and
shown once. Its scope says what each MCP tool does for it (Allow, Ask first or Block): a preset
("read", the default; "careful"; "full"; "checks") or "custom" with its own map in `modes`
(app.services.mcp_permissions); apps it adds wait for approval. Revoked tokens stop working at
once, and so do expired ones (expiry is optional, and required while a danger-zone switch is
on: `danger`, app.services.mcp_danger). Each token belongs to the person who made it and
can never do more than they may. A token made by the OAuth sign-in (Claude app,
claude.ai) also has a refresh token and an hourly access token; the OAuth clients and pending
sign-ins are two more tables. McpApproval holds the calls an Ask first tool made: each waits for a
person's yes in the dashboard, then runs as its token and keeps the result for the assistant.
DeviceLogin is one "sign in with the browser" from the secflash command or the VS Code add-on.

Uses: app.db. Used by: app.services.mcp_tokens, app.services.mcp_oauth, app.routes.mcp_tokens,
app.routes.mcp_oauth, app.services.device_login, worker.maintenance.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class McpToken(Base):
    __tablename__ = "mcp_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # The first characters, so the person can tell tokens apart ("sfm_Ab3d...").
    prefix: Mapped[str] = mapped_column(String(16))
    scope: Mapped[str] = mapped_column(String(8), default="read")
    # tool → "allow" | "ask" | "block" when scope is "custom"; None for the presets.
    modes: Mapped[dict[str, str] | None] = mapped_column(JSON, nullable=True)
    # The danger-zone switches that are on ("manage", "attack", "secrets"; app.services
    # .mcp_permissions.DANGER): empty unless an admin turned one on in the dashboard. A token
    # holding any must have expires_at set (app.services.mcp_danger).
    danger: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The person who made it (or approved its OAuth sign-in). The token can never do more than they
    # may: a member's token never runs admin-only tools. None once the account is removed: the
    # token then stops working.
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # OAuth only: the client it was issued to, and its refresh token (hashed, rotated on use).
    # expires_at is then the hourly access token's expiry; refresh_expires_at ends the connection.
    oauth_client_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    refresh_hash: Mapped[str | None] = mapped_column(
        String(64), unique=True, index=True, nullable=True
    )
    refresh_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class McpOAuthClient(Base):
    """A client that registered itself (OAuth dynamic client registration). Registering grants
    nothing: every token still needs the owner's yes on the consent page."""

    __tablename__ = "mcp_oauth_clients"

    client_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    info: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class McpOAuthRequest(Base):
    """One sign-in: created when a client asks to connect, approved or denied by the owner on the
    consent page, then its one-time code (hashed) is swapped for a token. Lives 10 minutes."""

    __tablename__ = "mcp_oauth_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(String(64))
    # redirect_uri, redirect_uri_provided_explicitly, code_challenge, state, scopes, resource
    params: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    scope: Mapped[str | None] = mapped_column(String(8), nullable=True)  # set on approval
    modes: Mapped[dict[str, str] | None] = mapped_column(JSON, nullable=True)  # custom map
    # Who approved it; the token it turns into is theirs.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    code_hash: Mapped[str | None] = mapped_column(
        String(64), unique=True, index=True, nullable=True
    )
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class McpApproval(Base):
    """One call to an Ask first tool. It waits ("pending") until a person approves it (it then
    runs as the token: "done" with its result, or "failed" with why) or denies it ("denied"), or
    until expires_at ("expired"). The assistant collects the outcome once, by repeating the call
    or with get_approvals; collected_at marks that. Arguments are the tool's own (never a key:
    the one tool that takes one, set_secret, is a danger-zone tool and those never ask first)."""

    __tablename__ = "mcp_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_id: Mapped[int] = mapped_column(
        ForeignKey("mcp_tokens.id", ondelete="CASCADE"), index=True
    )
    tool: Mapped[str] = mapped_column(String(64))
    arguments: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # SHA-256 of tool + arguments, so the same call repeated finds its request.
    call_hash: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The in-app alert that told the owner, marked seen once the request is answered.
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True
    )


class DeviceLogin(Base):
    """One sign-in from the secflash command or the VS Code add-on (RFC 8628's device flow). The
    tool holds a long device code and polls; the person types or opens the short user code in the
    dashboard, logged in with two-factor, and allows or denies. Both codes are stored hashed only.
    On allow nothing secret is stored: the token is made at the tool's next poll, handed over
    once, and the row is then spent ("used"). Lives 10 minutes; the worker's daily cleanup
    deletes old rows."""

    __tablename__ = "device_logins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # "cli" or "vscode", and the computer's name the tool sent (may be empty).
    client: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(60), default="")
    # Where the sign-in was started from, shown on the page that asks.
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Seconds the tool must wait between polls; raised by 5 each time it polls too fast.
    interval: Mapped[int] = mapped_column(Integer, default=5)
    last_polled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # pending, approved, denied or used (the token was handed over).
    status: Mapped[str] = mapped_column(String(16), default="pending")
    # Who allowed or denied it; the token is theirs.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    token_id: Mapped[int | None] = mapped_column(
        ForeignKey("mcp_tokens.id", ondelete="SET NULL"), nullable=True
    )
