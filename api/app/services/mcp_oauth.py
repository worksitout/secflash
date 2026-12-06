"""OAuth 2.1 sign-in for the MCP server, so clients that can't send a fixed Authorization header
(the Claude app, claude.ai connectors) can connect. It is SecFlash's own authorization server: no
outside identity service. Clients register themselves (that grants nothing), the owner logs in to
the dashboard (password + 2FA) and approves on a consent page that defaults to read-only (or
sets each tool to Allow, Ask first or Block), and the client gets an McpToken row like a
hand-made token: an hourly access token plus a rotating refresh token, both hashed, listed and
revocable in Settings → MCP. Hand-made "sfm_" tokens keep working. The token belongs to whoever
approved the sign-in, and a token whose person is gone stops working. Registration is open, so it
is rate-limited per address and a client that never got a token is dropped after a day.

Uses: mcp (OAuthAuthorizationServerProvider types), app.db, app.models, app.services.mcp_tokens,
app.services.mcp_permissions, app.services.events, app.security.ratelimit.
Used by: app.main, app.mcp_server, app.routes.mcp_oauth.
"""

import secrets
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

import anyio
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import McpOAuthClient, McpOAuthRequest, McpToken, User
from app.security import ratelimit
from app.services.actor import person_name
from app.services.events import log_event
from app.services.mcp_danger import block_reason
from app.services.mcp_permissions import SCOPES as ACCESS
from app.services.mcp_permissions import (
    modes_of,
    narrow_to_read,
    normalize,
    oauth_scopes,
    stored_danger,
    summary,
)
from app.services.mcp_tokens import find_token, hash_token

ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=90)
REQUEST_TTL = timedelta(minutes=10)
MAX_CLIENTS = 200  # registration is open, so cap how many rows it can make
UNUSED_CLIENT_TTL = timedelta(days=1)  # a client with no token by then goes
SCOPES = ["read", "full"]  # the OAuth scope strings; which tools is the token's own pick


def access_token_for(row: McpToken, plain: str, owner: User) -> AccessToken:
    """What the MCP server knows about a caller. claims["token_id"] is the McpToken row the tools
    rate-limit and log against, claims["modes"] every tool's mode right now (read from the row on
    every request, so a change in the dashboard applies at once); claims["user_id"], ["user_name"]
    and ["admin"] are the token's person and their role now (a member's token never runs
    admin-only tools); claims["danger"] the danger-zone switches an admin turned on for it and
    claims["danger_block"] why they don't count right now (empty when they do,
    app.services.mcp_danger); client_id is the OAuth client (or "token:<id>" for hand-made)."""
    return AccessToken(
        token=plain,
        client_id=row.oauth_client_id or f"token:{row.id}",
        scopes=oauth_scopes(row.scope, row.modes),
        expires_at=int(row.expires_at.timestamp()) if row.expires_at else None,
        claims={
            "token_id": row.id,
            "name": row.name,
            "scope": row.scope,
            "modes": modes_of(row.scope, row.modes),
            "user_id": owner.id,
            "user_name": person_name(owner),
            "admin": owner.is_admin,
            "danger": stored_danger(row.danger),
            "danger_block": block_reason(row, owner),
        },
    )


def _issue(row: McpToken) -> OAuthToken:
    """Put a fresh access + refresh token pair on the row (rotating the old one out)."""
    access = "sfm_" + secrets.token_urlsafe(32)
    refresh = "sfr_" + secrets.token_urlsafe(32)
    now = utcnow()
    row.token_hash = hash_token(access)
    row.prefix = access[:8]
    row.expires_at = now + ACCESS_TTL
    row.refresh_hash = hash_token(refresh)
    row.refresh_expires_at = now + REFRESH_TTL
    return OAuthToken(
        access_token=access,
        expires_in=int(ACCESS_TTL.total_seconds()),
        scope=" ".join(oauth_scopes(row.scope, row.modes)),
        refresh_token=refresh,
    )


def prune_unused_clients(db: Session) -> None:
    """Without this a burst of open registrations would hold the client table full for good."""
    used = select(McpToken.oauth_client_id).where(McpToken.oauth_client_id.is_not(None))
    db.execute(
        delete(McpOAuthClient).where(
            McpOAuthClient.created_at < utcnow() - UNUSED_CLIENT_TTL,
            McpOAuthClient.client_id.not_in(used),
        )
    )


def registration_allowed(ip: str) -> bool:
    """Count this try and say whether it may go on. Its own session: called before the MCP SDK's
    route, in a worker thread."""
    with get_sessionmaker()() as db:
        if ratelimit.registrations_locked(db, ip):
            return False
        ratelimit.record_registration(db, ip)
        db.commit()
    return True


def client_name(info: dict[str, Any]) -> str:
    return (str(info.get("client_name") or "").strip() or "MCP client")[:100]


# --- the consent page (cookie-authenticated routes call these) -------------------------------


def pending_request(db: Session, request_id: str) -> tuple[McpOAuthRequest, dict[str, Any]]:
    """An unanswered, unexpired sign-in and its client's info, or LookupError."""
    req = db.get(McpOAuthRequest, request_id)
    if req is None or req.scope is not None or req.used_at or req.expires_at <= utcnow():
        raise LookupError("This sign-in request has expired or was already answered.")
    client = db.get(McpOAuthClient, req.client_id)
    if client is None:
        raise LookupError("The app that asked to connect is no longer registered.")
    return req, client.info


def approve(
    db: Session,
    req: McpOAuthRequest,
    info: dict[str, Any],
    scope: str,
    modes: Mapping[str, str] | None = None,
    tools: list[str] | None = None,
    *,
    user_id: int,
) -> str:
    """Approve with a preset or "custom" + each tool's mode (or `tools`: those Allow, the rest
    Block) as the person `user_id`, whose token it becomes; returns where to send the browser
    (with the one-time code). ValueError for an unknown tool or mode."""
    req.scope, req.modes = normalize(scope, modes, tools)
    req.user_id = user_id
    code = secrets.token_urlsafe(32)
    req.code_hash = hash_token(code)
    log_event(
        db,
        "mcp_token_added",
        f"{client_name(info)} connected over OAuth ({summary(req.scope, req.modes)})",
        actor="user",
        data={"oauth_client_id": req.client_id},
    )
    return construct_redirect_uri(
        req.params["redirect_uri"], code=code, state=req.params.get("state")
    )


def deny(req: McpOAuthRequest) -> str:
    req.scope = "denied"
    req.used_at = utcnow()
    return construct_redirect_uri(
        req.params["redirect_uri"],
        error="access_denied",
        error_description="The owner said no.",
        state=req.params.get("state"),
    )


# --- the provider the MCP SDK calls ----------------------------------------------------------


async def _run[T](fn: Any, *args: Any) -> T:
    def go() -> T:
        with get_sessionmaker()() as db:
            out: T = fn(db, *args)
            db.commit()
            return out

    return await anyio.to_thread.run_sync(go)


class SecFlashOAuth(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """OAuthAuthorizationServerProvider for SecFlash. consent_url is the dashboard page that asks
    the owner (it takes ?request=<id>)."""

    def __init__(self, consent_url: str) -> None:
        self.consent_url = consent_url

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        def q(db: Session) -> OAuthClientInformationFull | None:
            row = db.get(McpOAuthClient, client_id)
            return OAuthClientInformationFull.model_validate(row.info) if row else None

        return await _run(q)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        def q(db: Session) -> None:
            prune_unused_clients(db)
            if (db.scalar(select(func.count()).select_from(McpOAuthClient)) or 0) >= MAX_CLIENTS:
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description="Too many registered clients on this SecFlash.",
                )
            db.add(
                McpOAuthClient(
                    client_id=str(client_info.client_id),
                    info=client_info.model_dump(mode="json", exclude_none=True),
                )
            )

        await _run(q)

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        def q(db: Session) -> str:
            db.execute(delete(McpOAuthRequest).where(McpOAuthRequest.expires_at <= utcnow()))
            req = McpOAuthRequest(
                id=secrets.token_urlsafe(24),
                client_id=str(client.client_id),
                params={
                    "redirect_uri": str(params.redirect_uri),
                    "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                    "code_challenge": params.code_challenge,
                    "state": params.state,
                    "scopes": params.scopes or ["read"],
                    "resource": params.resource,
                },
                expires_at=utcnow() + REQUEST_TTL,
            )
            db.add(req)
            return construct_redirect_uri(self.consent_url, request=req.id)

        return await _run(q)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        def q(db: Session) -> AuthorizationCode | None:
            req = db.scalar(
                select(McpOAuthRequest).where(
                    McpOAuthRequest.code_hash == hash_token(authorization_code)
                )
            )
            if (
                req is None
                or req.used_at is not None
                or req.client_id != client.client_id
                or req.scope not in ACCESS
            ):
                return None
            p = req.params
            return AuthorizationCode(
                code=authorization_code,
                scopes=oauth_scopes(req.scope, req.modes),
                expires_at=req.expires_at.timestamp(),
                client_id=req.client_id,
                code_challenge=p["code_challenge"],
                redirect_uri=p["redirect_uri"],
                redirect_uri_provided_explicitly=p["redirect_uri_provided_explicitly"],
                resource=p.get("resource"),
            )

        return await _run(q)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        def q(db: Session) -> OAuthToken:
            req = db.scalar(
                select(McpOAuthRequest)
                .where(McpOAuthRequest.code_hash == hash_token(authorization_code.code))
                .with_for_update()
            )
            if (
                req is None
                or req.used_at is not None
                or req.scope not in ACCESS
                or req.user_id is None
            ):
                raise TokenError(error="invalid_grant", error_description="code already used")
            req.used_at = utcnow()
            info = client.model_dump(mode="json", exclude_none=True)
            row = McpToken(
                name=f"{client_name(info)} (OAuth)"[:120],
                token_hash="",
                prefix="",
                scope=req.scope,
                modes=req.modes,
                oauth_client_id=req.client_id,
                created_by=req.user_id,
            )
            out = _issue(row)
            db.add(row)
            return out

        return await _run(q)

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        def q(db: Session) -> RefreshToken | None:
            row = db.scalar(
                select(McpToken).where(McpToken.refresh_hash == hash_token(refresh_token))
            )
            if (
                row is None
                or row.revoked_at is not None
                or row.oauth_client_id != client.client_id
                or row.refresh_expires_at is None
                or row.refresh_expires_at <= utcnow()
            ):
                return None
            return RefreshToken(
                token=refresh_token,
                client_id=row.oauth_client_id,
                scopes=oauth_scopes(row.scope, row.modes),
                expires_at=int(row.refresh_expires_at.timestamp()),
            )

        return await _run(q)

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        def q(db: Session) -> OAuthToken:
            row = db.scalar(
                select(McpToken)
                .where(McpToken.refresh_hash == hash_token(refresh_token.token))
                .with_for_update()
            )
            if row is None or row.revoked_at is not None:
                raise TokenError(error="invalid_grant", error_description="refresh token revoked")
            # A refresh can narrow access to its read tools, never widen it.
            if scopes and "full" not in scopes:
                row.scope, row.modes = narrow_to_read(row.scope, row.modes)
            return _issue(row)

        return await _run(q)

    async def load_access_token(self, token: str) -> AccessToken | None:
        def q(db: Session) -> AccessToken | None:
            row = find_token(db, token)
            owner = db.get(User, row.created_by) if row and row.created_by else None
            if row is None or owner is None:
                return None  # unknown, revoked, expired, or its person was removed
            row.last_used_at = utcnow()
            return access_token_for(row, token, owner)

        return await _run(q)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        def q(db: Session) -> None:
            h = hash_token(token.token)
            row = db.scalar(
                select(McpToken).where((McpToken.token_hash == h) | (McpToken.refresh_hash == h))
            )
            if row is not None and row.revoked_at is None:
                row.revoked_at = utcnow()
                log_event(db, "mcp_token_revoked", f"MCP token {row.name} revoked", actor="mcp")

        await _run(q)
