"""Tests for Sign in with your provider (OpenID Connect): a fake provider (an RSA key made here,
discovery, keys and token endpoint behind httpx.MockTransport) and the whole trip: linking from
Account, signing in and the authenticator code after it, the ID token checks, one-use state,
unknown accounts, the login limit on the callback, nothing when not set up, the secret never
sent back.

Uses: tests.helpers, app.services.oidc_provider (TRANSPORT), PyJWT, cryptography.
Used by: pytest.
"""

import base64
import hashlib
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Event, OidcLogin, User, UserIdentity
from app.services import oidc_provider as provider
from app.services.oidc import redirect_uri
from core.pinned_http import EndpointBlocked, pinned_client
from tests.helpers import client, invite_user, next_code, setup_admin

ISSUER = "https://idp.example"
CLIENT_ID = "secflash-client"
SECRET = "s3cret-value-for-tests"


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeIdp:
    """Answers discovery, the key list and the token endpoint like a real provider."""

    def __init__(self) -> None:
        self.key = _key()
        self.kid = "k1"
        self.published = [(self.kid, self.key)]
        self.sub = "user-123"
        # Overrides for the next ID token's claims (None removes one).
        self.claims: dict[str, Any] = {}
        self.sign_with: rsa.RSAPrivateKey | None = None
        self.nonce = ""
        self.challenge = ""
        self.jwks_calls = 0
        self.token_calls: list[httpx.Request] = []
        self.issuer = ISSUER

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
            "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["openid", "email", "profile"],
        }

    def jwks(self) -> dict[str, Any]:
        self.jwks_calls += 1
        keys = []
        for kid, k in self.published:
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key(), as_dict=True)
            keys.append({**jwk, "kid": kid, "use": "sig", "alg": "RS256"})
        return {"keys": keys}

    def id_token(self) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": self.sub,
            "iat": now,
            "exp": now + 300,
            "nonce": self.nonce,
            "email": "someone@example.com",
        }
        for k, v in self.claims.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        return jwt.encode(
            claims, self.sign_with or self.key, algorithm="RS256", headers={"kid": self.kid}
        )

    def token(self, request: httpx.Request) -> httpx.Response:
        self.token_calls.append(request)
        form = parse_qs(request.content.decode())
        verifier = form["code_verifier"][0]
        digest = hashlib.sha256(verifier.encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != self.challenge:
            return httpx.Response(400, json={"error": "invalid_grant"})
        basic = base64.b64encode(f"{CLIENT_ID}:{SECRET}".encode()).decode()
        if request.headers.get("authorization") != f"Basic {basic}":
            return httpx.Response(401, json={"error": "invalid_client"})
        return httpx.Response(200, json={"access_token": "x", "id_token": self.id_token()})

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(200, json=self.discovery())
        if url == f"{ISSUER}/jwks":
            return httpx.Response(200, json=self.jwks())
        if url == f"{ISSUER}/token" and request.method == "POST":
            return self.token(request)
        return httpx.Response(404)

    def saw(self, authorize_url: str) -> str:
        """Note the nonce and PKCE challenge from the sign-in URL; returns the state."""
        q = parse_qs(urlsplit(authorize_url).query)
        assert q["code_challenge_method"] == ["S256"]
        assert q["scope"] == ["openid email profile"]
        assert q["client_id"] == [CLIENT_ID]
        assert q["redirect_uri"] == [redirect_uri()]
        self.nonce = q["nonce"][0]
        self.challenge = q["code_challenge"][0]
        return q["state"][0]


@pytest.fixture
def idp(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeIdp]:
    fake = FakeIdp()
    monkeypatch.setattr(provider, "TRANSPORT", httpx.MockTransport(fake.handle))
    provider.clear_cache()
    yield fake
    provider.clear_cache()


def _configure(admin: TestClient, **extra: str) -> dict[str, Any]:
    body = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": SECRET,
        "label": "Sign in with Example ID",
        **extra,
    }
    r = admin.put("/api/auth/oidc/settings", json=body)
    assert r.status_code == 200, r.text
    return dict(r.json())


def _callback(c: TestClient, state: str, code: str = "the-code") -> httpx.Response:
    return c.get(
        "/api/auth/oidc/callback", params={"state": state, "code": code}, follow_redirects=False
    )


def _query(resp: httpx.Response) -> tuple[str, dict[str, str]]:
    loc = urlsplit(resp.headers["location"])
    return loc.path, {k: v[0] for k, v in parse_qs(loc.query).items()}


def _link(c: TestClient, idp: FakeIdp) -> httpx.Response:
    r = c.post("/api/auth/oidc/link")
    assert r.status_code == 200, r.text
    return _callback(c, idp.saw(r.json()["url"]))


def _start(c: TestClient, idp: FakeIdp, next_path: str = "") -> str:
    r = c.post("/api/auth/oidc/start", json={"next": next_path})
    assert r.status_code == 200, r.text
    return idp.saw(r.json()["url"])


@pytest.fixture
def linked(db: Session, idp: FakeIdp) -> tuple[TestClient, str]:
    """An admin with the provider set up and their provider account linked."""
    admin = client()
    secret, _ = setup_admin(admin)
    _configure(admin)
    r = _link(admin, idp)
    assert r.status_code == 303
    assert _query(r) == ("/settings/account", {"provider": "linked"})
    return admin, secret


def _fresh_login(db: Session, idp: FakeIdp, next_path: str = "") -> tuple[TestClient, str]:
    c = client()
    resp = _callback(c, _start(c, idp, next_path))
    return c, resp.headers["location"]


def test_happy_path_signs_in_then_asks_the_code(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str]
) -> None:
    admin, secret = linked
    assert admin.get("/api/auth/oidc/me").json()["linked"] is True
    ev = db.scalar(select(Event).where(Event.kind == "oidc_linked"))
    assert ev is not None and ev.user_name == f"User {ev.user_id}"

    c, location = _fresh_login(db, idp, next_path="/mcp/authorize?client_id=x")
    path, q = _query(httpx.Response(303, headers={"location": location}))
    assert path == "/login" and q == {"provider": "code", "next": "/mcp/authorize?client_id=x"}
    # The provider said yes, but that is only half a login: two-factor is still needed.
    assert c.get("/api/auth/me").status_code == 401
    assert c.get("/api/apps").status_code == 401
    assert c.post("/api/auth/two-factor", json={"code": "000000"}).status_code == 401
    step = db.scalar(select(User.totp_last_step))
    r = c.post("/api/auth/two-factor", json={"code": next_code(secret, step)})
    assert r.status_code == 200, r.text
    assert c.get("/api/apps").status_code == 200
    mine = [s for s in c.get("/api/auth/sessions").json() if s["current"]]
    assert mine[0]["via"] == "Example ID"
    login = db.scalars(select(Event).where(Event.kind == "login")).all()
    assert [e.data["method"] for e in login] == ["oidc"]
    # Client authentication and PKCE reached the token endpoint (checked by the fake).
    assert len(idp.token_calls) == 2
    ident = db.scalar(select(UserIdentity))
    assert ident is not None and ident.last_used_at is not None
    assert db.scalar(select(OidcLogin)) is None  # every trip is spent


BAD_TOKENS: dict[str, tuple[dict[str, Any], str]] = {
    "wrong_aud": ({"aud": "someone-else"}, "for another client ID"),
    "wrong_iss": ({"iss": "https://evil.example"}, "from another issuer"),
    "expired": ({"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200}, "expired"),
    "wrong_nonce": ({"nonce": "not-this-one"}, "nonce doesn't match"),
    "no_nonce": ({"nonce": None}, "nonce doesn't match"),
    "wrong_azp": ({"azp": "someone-else"}, "issued to another client ID"),
    "future_iat": ({"iat": int(time.time()) + 3600}, "dated in the future"),
    "no_sub": ({"sub": None}, "not valid"),
}


@pytest.mark.parametrize("change", ["bad_signature", *BAD_TOKENS])
def test_bad_id_tokens_are_refused(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str], change: str
) -> None:
    if change == "bad_signature":
        idp.sign_with, reason = _key(), "signature is wrong"
    else:
        idp.claims, reason = BAD_TOKENS[change]
    c = client()
    r = _callback(c, _start(c, idp))
    assert _query(r) == ("/login", {"provider_error": "failed"})
    assert c.get("/api/auth/me").status_code == 401
    assert c.post("/api/auth/two-factor", json={"code": "123456"}).status_code == 401
    fail = db.scalar(select(Event).where(Event.kind == "login_failed"))
    assert fail is not None and reason in fail.message, fail and fail.message


def test_state_is_one_use_and_tied_to_the_browser(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str]
) -> None:
    c = client()
    state = _start(c, idp)
    # Another browser can't finish this trip (no cookie for it).
    other = client()
    assert _query(_callback(other, state)) == ("/login", {"provider_error": "expired"})
    # ...and that attempt spent it, so the right browser can't either now.
    assert _query(_callback(c, state)) == ("/login", {"provider_error": "expired"})

    c2 = client()
    state = _start(c2, idp)
    assert _query(_callback(c2, state))[1] == {"provider": "code"}
    # Replayed: the same state again is refused.
    assert _query(_callback(c2, state)) == ("/login", {"provider_error": "expired"})
    assert _query(_callback(client(), "made-up")) == ("/login", {"provider_error": "expired"})


def test_expired_trip_is_refused(db: Session, idp: FakeIdp, linked: tuple[TestClient, str]) -> None:
    c = client()
    state = _start(c, idp)
    row = db.scalar(select(OidcLogin))
    assert row is not None
    row.expires_at = row.created_at.replace(year=2000)
    db.commit()
    assert _query(_callback(c, state)) == ("/login", {"provider_error": "expired"})


def test_unknown_subject_is_not_signed_in(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str]
) -> None:
    idp.sub = "somebody-else"
    c, location = _fresh_login(db, idp)
    assert "provider_error=not_linked" in location
    assert c.get("/api/auth/me").status_code == 401
    assert c.post("/api/auth/two-factor", json={"code": "123456"}).status_code == 401
    # No account is made and nobody is matched by email.
    assert db.scalar(select(User).where(User.email == "someone@example.com")) is None


def test_cancel_at_the_provider(db: Session, idp: FakeIdp, linked: tuple[TestClient, str]) -> None:
    c = client()
    state = _start(c, idp)
    r = c.get(
        "/api/auth/oidc/callback",
        params={"state": state, "error": "access_denied"},
        follow_redirects=False,
    )
    assert _query(r) == ("/login", {"provider_error": "cancelled"})
    assert db.scalar(select(OidcLogin)) is None


def test_callback_counts_toward_the_login_limit(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str]
) -> None:
    for _ in range(5):
        assert "expired" in _callback(client(), "made-up").headers["location"]
    # Now even a good trip from this address waits, and so does starting one.
    c = client()
    assert c.post("/api/auth/oidc/start").status_code == 429
    assert _query(_callback(c, "anything")) == ("/login", {"provider_error": "locked"})


def test_linking_and_unlinking(db: Session, idp: FakeIdp, linked: tuple[TestClient, str]) -> None:
    admin, _ = linked
    # Linking twice is refused.
    assert admin.post("/api/auth/oidc/link").status_code == 409
    # Someone else can't link the same provider account.
    member, _ = invite_user(admin)
    r = _link(member, idp)
    assert _query(r) == ("/settings/account", {"provider_error": "taken"})
    member_id = db.scalar(select(User.id).where(User.email == "member@example.com"))
    idp.sub = "member-sub"
    assert _query(_link(member, idp)) == ("/settings/account", {"provider": "linked"})
    links = admin.get("/api/auth/oidc/links").json()
    assert {(x["email"], x["current"]) for x in links} == {
        ("admin@example.com", True),
        ("member@example.com", True),
    }
    # A member can't see or remove anyone's link.
    assert member.get("/api/auth/oidc/links").status_code == 403
    assert member.delete(f"/api/auth/oidc/links/{member_id}").status_code == 403
    # The admin removes the member's link; the member's sign-in then stops.
    assert admin.delete(f"/api/auth/oidc/links/{member_id}").status_code == 204
    _, location = _fresh_login(db, idp)
    assert "not_linked" in location
    # Unlinking your own.
    assert admin.delete("/api/auth/oidc/link").status_code == 204
    assert admin.get("/api/auth/oidc/me").json()["linked"] is False
    assert admin.delete("/api/auth/oidc/link").status_code == 404
    kinds = db.scalars(select(Event.kind).where(Event.kind.like("oidc_%"))).all()
    assert kinds.count("oidc_unlinked") == 2 and kinds.count("oidc_linked") == 2


def test_nothing_when_not_set_up(db: Session, idp: FakeIdp) -> None:
    admin = client()
    setup_admin(admin)
    assert client().get("/api/auth/oidc/public").json() == {
        "enabled": False,
        "label": "",
        "name": "",
    }
    assert client().post("/api/auth/oidc/start").status_code == 404
    assert client().get("/api/auth/oidc/callback?state=x&code=y").status_code == 404
    assert admin.post("/api/auth/oidc/link").status_code == 404
    assert admin.get("/api/auth/oidc/me").json()["enabled"] is False
    # Issuer and client ID without the secret: still off.
    _configure(admin, client_secret="")
    assert client().get("/api/auth/oidc/public").json()["enabled"] is False


def test_secret_is_never_sent_back(db: Session, idp: FakeIdp) -> None:
    admin = client()
    setup_admin(admin)
    out = _configure(admin)
    assert out["client_secret_set"] is True and out["enabled"] is True
    assert out["redirect_uri"] == redirect_uri()
    for r in (
        admin.get("/api/auth/oidc/settings"),
        admin.get("/api/settings"),
        client().get("/api/auth/oidc/public"),
    ):
        assert SECRET not in r.text
    # Saving without a secret keeps the saved one.
    out = admin.put(
        "/api/auth/oidc/settings",
        json={"issuer": ISSUER, "client_id": CLIENT_ID, "label": ""},
    ).json()
    assert out["client_secret_set"] is True and out["label"] == ""
    assert out["default_label"] == "Sign in with idp.example"
    stored = db.scalars(select(Event.message).where(Event.kind == "oidc_settings_changed")).all()
    assert stored and all(SECRET not in m for m in stored)
    assert client().get("/api/auth/oidc/public").json()["label"] == "Sign in with idp.example"


def test_test_button_reports_the_discovery(db: Session, idp: FakeIdp) -> None:
    admin = client()
    setup_admin(admin)
    assert admin.post("/api/auth/oidc/test").status_code == 400
    _configure(admin)
    r = admin.post("/api/auth/oidc/test").json()
    assert r["ok"] is True
    names = {c["name"]: c for c in r["checks"]}
    assert names["Signing keys"]["message"].startswith("1 key(s)")
    assert "client_secret_basic" in names["Token endpoint"]["message"]
    # A provider calling itself something else.
    idp.issuer = "https://other.example"
    r = admin.post("/api/auth/oidc/test").json()
    assert r["ok"] is False and "other.example" in r["message"]


def test_rotated_key_is_fetched_once(
    db: Session, idp: FakeIdp, linked: tuple[TestClient, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = idp.jwks_calls
    new = _key()
    idp.published.append(("k2", new))
    idp.kid, idp.sign_with = "k2", new
    provider._jwks.clear()
    # The cached list is from before the rotation: no k2 in it.
    provider._jwks[f"{ISSUER}/jwks"] = (time.monotonic(), {"keys": []})
    monkeypatch.setattr(provider, "JWKS_REFETCH_GAP", 0.0)
    _, location = _fresh_login(db, idp)
    assert "provider=code" in location
    assert idp.jwks_calls == calls + 1


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://idp.example", True),
        ("http://192.168.1.10:9000/application/o/secflash/", True),
        ("http://auth.lan", True),
        ("http://8.8.8.8", False),
        ("https://169.254.169.254", False),
        ("https://postgres", False),
        ("https://zap-control", False),
        ("ftp://idp.example", False),
        ("https://user:pw@idp.example", False),
        ("https://idp.example/?x=1", False),
    ],
)
def test_issuer_addresses(url: str, ok: bool) -> None:
    if ok:
        checked = provider.check_url(url, "issuer URL")
        assert bool(provider.http_warning(checked)) == url.startswith("http://")
    else:
        with pytest.raises(provider.ProviderError):
            provider.check_url(url, "issuer URL")


def test_pinned_client_reaches_only_its_host() -> None:
    mock = httpx.MockTransport(lambda r: httpx.Response(200, json={}))
    with pinned_client({("idp.example", 443): False}, what="the provider", transport=mock) as c:
        assert c.get("https://idp.example/x").status_code == 200
        with pytest.raises(EndpointBlocked):
            c.get("https://elsewhere.example/x")


def test_discovery_endpoints_are_checked(db: Session, idp: FakeIdp) -> None:
    doc = idp.discovery()
    idp.discovery = lambda: {**doc, "token_endpoint": "http://169.254.169.254/token"}  # type: ignore[method-assign]
    with pytest.raises(provider.ProviderError):
        provider.discover(ISSUER, fresh=True)
    idp.discovery = lambda: {**doc, "id_token_signing_alg_values_supported": ["HS256"]}  # type: ignore[method-assign]
    with pytest.raises(provider.ProviderError, match="HS256"):
        provider.discover(ISSUER, fresh=True)
