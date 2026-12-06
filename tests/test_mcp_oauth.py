"""Tests for the MCP OAuth sign-in (for the Claude app and claude.ai): discovery files at the root
paths clients look for, client registration, the consent page (admin, CSRF, read by default),
code → token with PKCE, one-time codes, refresh rotation, revoking in Settings, and denial; each
real client's registration and callback (Claude Code, VS Code, Cursor, claude.ai) end to end; and
that open registration can't fill the client table for good (old unused clients go, rate limit).

Uses: fastapi.testclient, the API client, the shared mcp_http fixture. Used by: pytest.
"""

import base64
import hashlib
import secrets
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import LoginAttempt, McpOAuthClient, McpToken
from app.security import ratelimit
from app.services import mcp_oauth
from tests.helpers import client, setup_admin

REDIRECT = "http://localhost:43123/callback"
RPC = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _register(c: TestClient) -> str:
    r = c.post(
        "/api/register",
        json={
            "redirect_uris": [REDIRECT],
            "client_name": "Claude",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert r.status_code == 201, r.text
    return str(r.json()["client_id"])


def _start(c: TestClient, client_id: str, challenge: str, scope: str = "read") -> str:
    """Runs /api/authorize; returns the consent page's request id."""
    r = c.get(
        "/api/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st4te",
            "scope": scope,
        },
        follow_redirects=False,
    )
    assert r.status_code == 302, r.text
    to = urlsplit(r.headers["location"])
    assert to.path == "/mcp/authorize"
    return parse_qs(to.query)["request"][0]


def _tools(mcp_http: TestClient, token: str) -> Any:
    return mcp_http.post(
        "/api/mcp",
        headers={**RPC, "Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )


def test_discovery_files_are_at_the_root(mcp_http: TestClient) -> None:
    r = mcp_http.post("/api/mcp", headers=RPC, json={"jsonrpc": "2.0", "id": 1, "method": "x"})
    assert r.status_code == 401
    meta_url = r.headers["www-authenticate"].split('resource_metadata="')[1].split('"')[0]
    prm = mcp_http.get(urlsplit(meta_url).path)
    assert prm.status_code == 200
    issuer = prm.json()["authorization_servers"][0].rstrip("/")
    assert issuer.endswith("/api") and prm.json()["resource"].endswith("/api/mcp")
    asm = mcp_http.get("/.well-known/oauth-authorization-server" + urlsplit(issuer).path)
    assert asm.status_code == 200
    body = asm.json()
    assert body["issuer"].rstrip("/") == issuer
    assert body["registration_endpoint"].endswith("/api/register")
    assert body["code_challenge_methods_supported"] == ["S256"]


def test_sign_in_approve_use_refresh_revoke(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    client_id = _register(mcp_http)
    verifier, challenge = _pkce()
    req_id = _start(mcp_http, client_id, challenge)

    # The consent API is for the logged-in admin only, and keeps the CSRF check.
    assert mcp_http.get(f"/api/mcp-oauth/requests/{req_id}").status_code == 401
    shown = admin.get(f"/api/mcp-oauth/requests/{req_id}").json()
    assert shown["client_name"] == "Claude" and shown["redirect_host"] == "localhost:43123"
    assert shown["wants_full"] is False
    no_csrf = admin.post(
        f"/api/mcp-oauth/requests/{req_id}/approve", json={}, headers={"X-SecFlash": ""}
    )
    assert no_csrf.status_code == 403

    back = admin.post(f"/api/mcp-oauth/requests/{req_id}/approve", json={"scope": "full"})
    assert back.status_code == 200
    q = parse_qs(urlsplit(back.json()["redirect"]).query)
    assert q["state"] == ["st4te"]
    code = q["code"][0]
    # Answered requests can't be answered again.
    assert admin.get(f"/api/mcp-oauth/requests/{req_id}").status_code == 404

    exchange = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "client_id": client_id,
        "code_verifier": verifier,
    }
    bad = mcp_http.post("/api/token", data={**exchange, "code_verifier": "wrong" * 10})
    assert bad.status_code == 400
    tok = mcp_http.post("/api/token", data=exchange)
    assert tok.status_code == 200, tok.text
    tokens = tok.json()
    assert tokens["scope"] == "read full" and tokens["expires_in"] == 3600
    assert mcp_http.post("/api/token", data=exchange).status_code == 400  # one-time code

    assert _tools(mcp_http, tokens["access_token"]).status_code == 200
    listed = admin.get("/api/mcp-tokens").json()
    assert listed[0]["name"] == "Claude (OAuth)" and listed[0]["oauth_client_id"] == client_id

    refreshed = mcp_http.post(
        "/api/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )
    assert refreshed.status_code == 200, refreshed.text
    new = refreshed.json()
    assert _tools(mcp_http, tokens["access_token"]).status_code == 401  # rotated out
    assert _tools(mcp_http, new["access_token"]).status_code == 200
    reuse = mcp_http.post(
        "/api/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )
    assert reuse.status_code == 400

    assert admin.delete(f"/api/mcp-tokens/{listed[0]['id']}").status_code == 204
    assert _tools(mcp_http, new["access_token"]).status_code == 401


def test_denied_sign_in_gives_no_code(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    client_id = _register(mcp_http)
    _, challenge = _pkce()
    req_id = _start(mcp_http, client_id, challenge)
    back = admin.post(f"/api/mcp-oauth/requests/{req_id}/deny")
    q = parse_qs(urlsplit(back.json()["redirect"]).query)
    assert q["error"] == ["access_denied"] and "code" not in q
    assert admin.post(f"/api/mcp-oauth/requests/{req_id}/approve", json={}).status_code == 404


def test_sign_in_with_picked_tools(db: Session, mcp_http: TestClient) -> None:
    """The consent page can tick exactly which tools the client gets, like a hand-made token."""
    admin = client()
    setup_admin(admin)
    client_id = _register(mcp_http)
    verifier, challenge = _pkce()
    req_id = _start(mcp_http, client_id, challenge)
    approve = f"/api/mcp-oauth/requests/{req_id}/approve"
    bad = admin.post(approve, json={"scope": "custom", "tools": ["load_test"]})
    assert bad.status_code == 422  # attack-style checks are never a tool
    back = admin.post(approve, json={"scope": "custom", "tools": ["get_apps", "get_app"]})
    assert back.status_code == 200
    code = parse_qs(urlsplit(back.json()["redirect"]).query)["code"][0]
    tok = mcp_http.post(
        "/api/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200, tok.text
    assert tok.json()["scope"] == "read"  # nothing beyond reading was ticked
    listed = _tools(mcp_http, tok.json()["access_token"]).json()["result"]["tools"]
    assert {t["name"] for t in listed} == {"get_apps", "get_app"}
    row = admin.get("/api/mcp-tokens").json()[0]
    assert row["scope"] == "custom" and row["tools"] == ["get_app", "get_apps"]


def test_auth_server_metadata_lists_public_clients_everywhere(mcp_http: TestClient) -> None:
    """Claude Code, Cursor and VS Code sign in as public clients (PKCE, no secret). Every path a
    client may look for the metadata at says so."""
    paths = [
        "/.well-known/oauth-authorization-server/api",  # RFC 8414 for the issuer /api
        "/.well-known/oauth-authorization-server",  # clients that look at the bare root
        "/api/.well-known/oauth-authorization-server",
    ]
    for path in paths:
        r = mcp_http.get(path)
        assert r.status_code == 200, path
        body = r.json()
        assert body["token_endpoint_auth_methods_supported"][0] == "none", path
        assert body["registration_endpoint"].endswith("/api/register")
        assert int(r.headers["content-length"]) == len(r.content)
    prm = mcp_http.get("/.well-known/oauth-protected-resource/api/mcp").json()
    assert prm["scopes_supported"] == ["read"]


# What each client registers (dynamic client registration) and the callback it then uses. From
# the clients' docs: Claude Code listens on http://localhost:<port>/callback, VS Code uses
# http://127.0.0.1:33418 (and https://vscode.dev/redirect on the web), Cursor its
# cursor://anysphere.cursor-mcp/oauth/callback or http://localhost:8787/callback, and claude.ai
# its own https callback with a client secret.
CLIENTS: list[tuple[str, dict[str, Any], str]] = [
    (
        "Claude Code",
        {
            "redirect_uris": ["http://localhost:51234/callback"],
            "token_endpoint_auth_method": "none",
        },
        "http://localhost:51234/callback",
    ),
    (
        "Visual Studio Code",
        {
            "redirect_uris": ["http://127.0.0.1:33418", "https://vscode.dev/redirect"],
            "token_endpoint_auth_method": "none",
        },
        "http://127.0.0.1:33418/",
    ),
    (
        "Cursor",
        {
            "redirect_uris": [
                "cursor://anysphere.cursor-mcp/oauth/callback",
                "http://localhost:8787/callback",
            ],
            "token_endpoint_auth_method": "none",
        },
        "cursor://anysphere.cursor-mcp/oauth/callback",
    ),
    (
        "Claude",
        {"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]},
        "https://claude.ai/api/mcp/auth_callback",
    ),
]


def test_each_client_signs_in_end_to_end(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    for name, meta, redirect in CLIENTS:
        reg = mcp_http.post(
            "/api/register",
            json={
                "client_name": name,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                **meta,
            },
        )
        assert reg.status_code == 201, (name, reg.text)
        info = reg.json()
        verifier, challenge = _pkce()
        r = mcp_http.get(
            "/api/authorize",
            params={
                "response_type": "code",
                "client_id": info["client_id"],
                "redirect_uri": redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s",
                "scope": "read",
                "resource": "http://localhost:5173/api/mcp",
            },
            follow_redirects=False,
        )
        assert r.status_code == 302, (name, r.text)
        req_id = parse_qs(urlsplit(r.headers["location"]).query)["request"][0]
        assert admin.get(f"/api/mcp-oauth/requests/{req_id}").json()["client_name"] == name
        back = admin.post(f"/api/mcp-oauth/requests/{req_id}/approve", json={}).json()
        assert back["redirect"].startswith(redirect.rstrip("/")), name
        code = parse_qs(urlsplit(back["redirect"]).query)["code"][0]
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": info["client_id"],
            "code_verifier": verifier,
        }
        if info.get("client_secret"):
            form["client_secret"] = info["client_secret"]
        tok = mcp_http.post("/api/token", data=form)
        assert tok.status_code == 200, (name, tok.text)
        assert tok.json()["scope"] == "read"  # the consent page's default
        assert _tools(mcp_http, tok.json()["access_token"]).status_code == 200, name
    names = {t["name"] for t in admin.get("/api/mcp-tokens").json()}
    assert names == {f"{n} (OAuth)" for n, _, _ in CLIENTS}


def test_unregistered_callback_is_refused(db: Session, mcp_http: TestClient) -> None:
    client_id = _register(mcp_http)
    _, challenge = _pkce()
    r = mcp_http.get(
        "/api/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "https://evil.example/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert r.status_code == 400  # never sent on to an address the client didn't register


def _old_clients(db: Session, count: int) -> None:
    long_ago = utcnow() - timedelta(days=2)
    db.add_all(
        McpOAuthClient(client_id=f"old-{n}", info={}, created_at=long_ago) for n in range(count)
    )
    db.commit()


def _clients(db: Session) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(McpOAuthClient)) or 0


def test_old_clients_that_never_got_a_token_make_room(db: Session, mcp_http: TestClient) -> None:
    _old_clients(db, mcp_oauth.MAX_CLIENTS)
    _register(mcp_http)
    assert _clients(db) == 1


def test_a_client_with_a_token_or_a_fresh_one_stays(db: Session, mcp_http: TestClient) -> None:
    _old_clients(db, 2)
    db.add(McpOAuthClient(client_id="fresh", info={}))
    db.add(McpToken(name="x", token_hash="h", prefix="p", oauth_client_id="old-0"))
    db.commit()
    _register(mcp_http)
    db.expire_all()
    assert db.get(McpOAuthClient, "old-0") is not None
    assert db.get(McpOAuthClient, "old-1") is None
    assert db.get(McpOAuthClient, "fresh") is not None


def test_a_full_table_of_real_clients_still_refuses(db: Session, mcp_http: TestClient) -> None:
    db.add_all(McpOAuthClient(client_id=f"c{n}", info={}) for n in range(mcp_oauth.MAX_CLIENTS))
    db.commit()
    r = mcp_http.post(
        "/api/register",
        json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"},
    )
    assert r.status_code == 400 and "Too many" in r.text


def test_registration_is_rate_limited_per_address(db: Session, mcp_http: TestClient) -> None:
    for _ in range(ratelimit.MAX_REGISTRATIONS):
        _register(mcp_http)
    r = mcp_http.post(
        "/api/register",
        json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"},
    )
    assert r.status_code == 429 and r.json()["error"]
    assert _clients(db) == ratelimit.MAX_REGISTRATIONS
    assert not ratelimit.registrations_locked(db, "203.0.113.7")


def test_registering_never_counts_against_a_login(db: Session, mcp_http: TestClient) -> None:
    for _ in range(ratelimit.MAX_FAILS + 1):
        _register(mcp_http)
    assert not ratelimit.is_locked(db, "someone@example.com", "testclient")
    assert db.scalar(select(func.count()).where(LoginAttempt.success.is_(False))) == 0


def test_catalogue_names_the_address_sign_in_works_at(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    assert admin.get("/api/mcp-tokens/catalogue").json()["mcp_url"].endswith("/api/mcp")
