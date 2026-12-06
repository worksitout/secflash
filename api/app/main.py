"""FastAPI app: mounts every route under /api, the MCP server at /api/mcp with its OAuth endpoints
(/api/authorize, /api/token, /api/register, /api/revoke; bearer tokens or client credentials, so
no CSRF header there) and their discovery files at the root /.well-known paths clients look for,
adds the CSRF header check (not on the signed hooks or the heartbeat pings at /api/hb/, which
carry no cookie) and security headers, and serves the OpenAPI file the web client is
generated from. Diun's notices come in outside /api too, at /internal/hooks/diun: Caddy only passes
/api on, so that path answers inside the compose network alone. The hosted version's management API
sits outside /api, at /manage (bearer token
only, never a cookie; not found on a self-hosted install), and while the install is suspended
every other path but /api/health answers 503 with one plain message. A plan limit's refusal
(app.services.limits) becomes its message and status here.

Uses: app.routes.*, app.mcp_server, app.services (limits, suspension), core.cloud_mode.
Used by: uvicorn (`uvicorn app.main:app`), tests.
"""

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import anyio
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from starlette.routing import Route
from starlette.types import Message, Receive, Scope, Send

from app.deps import client_ip
from app.mcp_server import build_server
from app.routes import (
    account,
    agent_prompts,
    alert_chain,
    alert_rules,
    alert_texts,
    alerts,
    app_copies,
    app_state,
    apps,
    auth,
    backups,
    cloud,
    detections,
    device_login,
    digest,
    dmarc,
    events,
    expected,
    github,
    heartbeats,
    home,
    hooks,
    install,
    integrations,
    inventory,
    issue_team,
    issues,
    limits,
    malware_watch,
    manage,
    mcp_approvals,
    mcp_oauth,
    mcp_tokens,
    metrics,
    monitoring,
    oidc,
    pdf_branding,
    pins,
    projects,
    protections,
    re_exposure,
    render,
    report_pdfs,
    reports,
    scan_options,
    scans,
    schedules,
    server_watch,
    servers,
    sessions,
    settings,
    speed,
    test_accounts,
    threats,
    trash,
    trends,
    upload_parts,
    uploads,
    uptime,
    users,
    visuals,
)
from app.routes.repos import router as repos_router
from app.services import mcp_oauth as mcp_oauth_service
from app.services import suspension
from app.services.app_lookup import AppTaken
from app.services.limits import LimitReached
from core import cloud_mode
from core.logs import hide_secret_paths, quiet_http_clients

quiet_http_clients()  # outgoing URLs can hold keys; never in the log
hide_secret_paths()  # nor the tokens in ping and deploy hook addresses
mcp_server = build_server()
# Stateless JSON over HTTP: no sessions to keep, works through Caddy and an SSH tunnel. Callers are
# checked by bearer token, so the DNS-rebinding host check (for unauthenticated local servers)
# would only get in the way of the tunnel's and the domain's host names.
mcp_http = mcp_server.streamable_http_app(
    streamable_http_path="/mcp",
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with mcp_server.session_manager.run():
        yield


app = FastAPI(
    title="SecFlash API",
    version="0.1.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

CSRF_HEADER = "x-secflash"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


MCP_PATHS = {
    *("/api/mcp", "/api/mcp/"),
    *("/api/authorize", "/api/token", "/api/register", "/api/revoke"),
}


def is_mcp_path(path: str) -> bool:
    """/api/mcp itself (and its auth metadata), not look-alikes such as /api/mcp-tokens, which
    are cookie routes and keep the CSRF check."""
    return path in MCP_PATHS or path.startswith("/api/.well-known/")


NO_CSRF_PATHS = ("/api/hooks/github", "/api/hooks/deploy/", "/api/hb/")
REGISTER_PATH = "/api/register"  # the MCP SDK's route, so its rate limit sits here


@app.middleware("http")
async def limit_client_registration(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    if request.method == "POST" and request.url.path == REGISTER_PATH:
        allowed = await anyio.to_thread.run_sync(
            mcp_oauth_service.registration_allowed, client_ip(request)
        )
        if not allowed:
            return JSONResponse(
                {
                    "error": "too_many_requests",
                    "error_description": "Too many client registrations from this address.",
                },
                status_code=429,
            )
    return await call_next(request)


@app.middleware("http")
async def csrf_and_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    # Browsers can't add a custom header to a cross-site form post, so requiring one on
    # every change blocks CSRF on top of the SameSite=Strict cookie.
    if (
        request.method not in SAFE_METHODS
        and request.url.path.startswith("/api/")
        and not is_mcp_path(request.url.path)  # bearer token, not a cookie
        and not request.url.path.startswith(NO_CSRF_PATHS)  # signed or secret, no cookie used
        and request.headers.get(CSRF_HEADER) != "1"
    ):
        return JSONResponse({"detail": "missing X-SecFlash header"}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


HEALTH_PATH = "/api/health"  # the container's own health check: answers while suspended too
SUSPENDED_HEADER = "X-SecFlash-Suspended"


@app.middleware("http")
async def manage_and_suspension(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Added last, so it runs first: nothing else answers for a suspended install."""
    path = request.url.path
    if path == manage.PREFIX or path.startswith(manage.PREFIX + "/"):
        if not cloud_mode.management_api_on():
            return JSONResponse({"detail": "Not Found"}, status_code=404)
    elif path != HEALTH_PATH and await anyio.to_thread.run_sync(suspension.is_suspended_now):
        # The header tells the dashboard this 503 is on purpose, not a server it can't reach.
        return JSONResponse(
            {"detail": suspension.MESSAGE, "suspended": True},
            status_code=503,
            headers={SUSPENDED_HEADER: "1"},
        )
    return await call_next(request)


@app.exception_handler(LimitReached)
async def limit_reached(_: Request, exc: LimitReached) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, status_code=exc.status)


@app.exception_handler(AppTaken)
async def app_taken(_: Request, exc: AppTaken) -> JSONResponse:
    """409 with the reason; trashed_app_id lets the Add app form offer Restore."""
    body: dict[str, object] = {"detail": str(exc)}
    if exc.trashed_app_id is not None:
        body["trashed_app_id"] = exc.trashed_app_id
    return JSONResponse(body, status_code=409)


for r in (
    auth.router,
    apps.router,
    app_state.router,
    hooks.router,
    heartbeats.pings,  # open: the token is the only way in
    heartbeats.router,
    app_copies.router,
    scans.router,
    issue_team.router,
    issues.router,
    events.router,
    uptime.router,
    settings.router,
    speed.router,
    trends.router,
    visuals.router,
    account.router,
    sessions.router,
    oidc.router,
    users.router,
    alert_rules.router,
    alert_chain.router,
    digest.router,
    digest.me_router,
    alert_texts.router,
    alerts.router,
    home.router,
    integrations.router,
    projects.router,
    trash.router,
    uploads.router,
    github.router,
    reports.router,
    report_pdfs.router,
    render.router,
    pdf_branding.router,
    mcp_tokens.router,
    agent_prompts.router,
    mcp_approvals.router,
    mcp_oauth.router,
    device_login.router,
    inventory.router,
    re_exposure.router,
    test_accounts.router,
    dmarc.router,
    servers.router,
    server_watch.router,
    server_watch.internal,
    malware_watch.router,
    protections.router,
    cloud.router,
    expected.router,
    threats.router,
    schedules.router,
    monitoring.router,
    detections.router,
    install.router,
    limits.router,
    manage.router,
    pins.router,
    upload_parts.router,
    metrics.router,
    scan_options.router,
    backups.router,
    repos_router,
):
    app.include_router(r)


@app.get("/api/health", tags=["meta"])
def health() -> dict[str, str]:
    return {"status": "ok"}


AS_META = "/.well-known/oauth-authorization-server"


def with_public_clients(body: bytes) -> bytes:
    """The authorization server metadata, also listing "none" as a token endpoint auth method:
    Claude Code, Cursor and VS Code register as public clients (PKCE, no secret), which the
    server accepts but the SDK's metadata leaves out."""
    try:
        meta = json.loads(body)
    except ValueError:
        return body
    methods = meta.get("token_endpoint_auth_methods_supported")
    if isinstance(methods, list) and "none" not in methods:
        meta["token_endpoint_auth_methods_supported"] = ["none", *methods]
    return json.dumps(meta).encode()


class _WellKnown:
    """Serves one of the MCP app's discovery files at the root path a client looks for (RFC 9728
    and RFC 8414 put /.well-known before the path, so /api/... can't hold them). The
    authorization server metadata goes through with_public_clients."""

    def __init__(self, inner_path: str) -> None:
        self.inner_path = inner_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        inner = {**scope, "path": self.inner_path, "raw_path": self.inner_path.encode()}
        inner = {**inner, "root_path": ""}
        if self.inner_path != AS_META or scope.get("method") != "GET":
            await mcp_http(inner, receive, send)
            return
        start: dict[str, Any] = {}
        chunks: list[bytes] = []

        async def collect(message: Message) -> None:
            if message["type"] == "http.response.start":
                start.update(message)
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await mcp_http(inner, receive, collect)
        body = b"".join(chunks)
        if start.get("status") == 200:
            body = with_public_clients(body)
        headers = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
        headers.append((b"content-length", str(len(body)).encode()))
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": body})


# Root path → the path inside the MCP app (mounted at /api). The authorization server's metadata
# is also at the bare root path and at /api/.well-known/..., for clients that look there.
RESOURCE_META = "/.well-known/oauth-protected-resource/api/mcp"
WELL_KNOWN = {
    RESOURCE_META: RESOURCE_META,
    f"{AS_META}/api": AS_META,
    AS_META: AS_META,
    f"/api{AS_META}": AS_META,
}
for outer, inner in WELL_KNOWN.items():
    app.router.routes.append(Route(outer, _WellKnown(inner), methods=["GET", "OPTIONS"]))


# Keep this the last line: every /api route above (including health) must win over the mount.
# The MCP app answers /api/mcp, the OAuth endpoints and their metadata.
app.mount("/api", mcp_http)
