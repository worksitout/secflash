"""Talking to the admin's OpenID Connect provider: checking its addresses, reading its discovery
document, exchanging the code for tokens and verifying the ID token (signature from the
provider's published keys, iss, aud, azp, exp/iat with a small leeway, nonce).

The provider is admin-configured, not a scan target, so it doesn't go through core.targets.
Every request goes through core.pinned_http.pinned_client, pinned to the one host it is meant
for (the issuer for discovery; the hosts the discovery names for the token and key endpoints),
no redirects, short timeouts. https everywhere; plain http only on this machine or the LAN
(self-hosted Authentik or Keycloak), with a warning. Cloud metadata, link-local and SecFlash's
own service names are refused.
Uses: httpx, PyJWT, core.pinned_http. Used by: app.services.oidc, app.routes.oidc.
"""

import base64
import hashlib
import hmac
import ipaddress
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
import jwt

from core.pinned_http import EndpointBlocked, check_ip, is_local, own_service_names, pinned_client

SCOPES = "openid email profile"
# Asymmetric signatures only: never "none", and no HMAC (that would make the client secret a
# signing key).
ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
LEEWAY = 60  # seconds of clock difference allowed on exp and iat
TIMEOUT = 8.0
MAX_BODY = 512 * 1024
DISCOVERY_TTL = 3600.0
JWKS_TTL = 3600.0
# An unknown key id refetches the keys, at most this often (a forged kid can't hammer them).
JWKS_REFETCH_GAP = 30.0
# Tests replace the network with an httpx.MockTransport; the host pinning stays.
TRANSPORT: httpx.BaseTransport | None = None


class ProviderError(ValueError):
    """Something about the provider or its answer is wrong; the message says what, plainly."""


@dataclass(frozen=True)
class Url:
    url: str
    host: str
    port: int
    # Plain http: only allowed when the host is on this machine or the LAN.
    plain_http: bool


def check_url(url: str, what: str, *, allow_query: bool = False) -> Url:
    """Validate a provider address without DNS (the name is checked again at connect time)."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ProviderError(f"The {what} starts with https://.")
    if parts.username or parts.password:
        raise ProviderError(f"The {what} has no user name or password in it.")
    if parts.fragment or (parts.query and not allow_query):
        raise ProviderError(f"The {what} has no ?query or #part.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ProviderError(f"The {what} needs a host.")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ProviderError(f"The {what} has a port from 1 to 65535.") from exc
    if host in own_service_names():
        raise ProviderError(f"{host} is one of SecFlash's own services.")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        try:
            check_ip(ip)
        except EndpointBlocked as exc:
            raise ProviderError(f"The {what}: {exc}.") from exc
        if scheme == "http" and not is_local(ip):
            raise ProviderError(f"The {what} uses https:// (plain http only on the LAN).")
    return Url(url.strip(), host, port, scheme == "http")


def http_warning(url: Url) -> str:
    if not url.plain_http:
        return ""
    return (
        f"{url.host} uses plain http. That only works on this machine or the LAN, and anyone on "
        "that network can read the sign-in. Use https:// when you can."
    )


def same_issuer(a: str, b: str) -> bool:
    return a.strip().rstrip("/") == b.strip().rstrip("/")


@dataclass(frozen=True)
class Discovery:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    # client_secret_basic or client_secret_post.
    auth_method: str
    algs: tuple[str, ...]
    # None when the document doesn't list them.
    pkce_methods: tuple[str, ...] | None
    scopes: tuple[str, ...] | None
    warnings: tuple[str, ...]


def _client(url: Url) -> httpx.Client:
    return pinned_client(
        {(url.host, url.port): url.plain_http},
        what="the sign-in provider",
        timeout=TIMEOUT,
        transport=TRANSPORT,
    )


def _json(resp: httpx.Response, what: str) -> dict[str, Any]:
    if resp.status_code != 200:
        raise ProviderError(f"{what} answered HTTP {resp.status_code}.")
    if len(resp.content) > MAX_BODY:
        raise ProviderError(f"{what} sent more than {MAX_BODY // 1024} KB.")
    try:
        body = resp.json()
    except ValueError as exc:
        raise ProviderError(f"{what} did not send JSON.") from exc
    if not isinstance(body, dict):
        raise ProviderError(f"{what} did not send a JSON object.")
    return body


def _get_json(url: Url, what: str) -> dict[str, Any]:
    try:
        with _client(url) as c:
            resp = c.get(url.url, headers={"Accept": "application/json"})
    except EndpointBlocked as exc:
        raise ProviderError(f"{what}: {exc}.") from exc
    except httpx.HTTPError as exc:
        raise ProviderError(f"Could not reach {url.host} ({type(exc).__name__}).") from exc
    return _json(resp, what)


def _strings(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, list):
        return None
    return tuple(str(v) for v in value)


_discovery: dict[str, tuple[float, Discovery]] = {}
_jwks: dict[str, tuple[float, dict[str, Any]]] = {}


def clear_cache() -> None:
    _discovery.clear()
    _jwks.clear()


def discovery_url(issuer: str) -> str:
    return issuer.strip().rstrip("/") + "/.well-known/openid-configuration"


def discover(issuer: str, *, fresh: bool = False) -> Discovery:
    """The provider's discovery document, checked, cached for an hour."""
    key = issuer.strip()
    hit = _discovery.get(key)
    if hit and not fresh and time.monotonic() - hit[0] < DISCOVERY_TTL:
        return hit[1]
    base = check_url(key, "issuer URL")
    doc = _get_json(check_url(discovery_url(key), "issuer URL"), "The discovery document")
    found = str(doc.get("issuer", ""))
    if not same_issuer(found, key):
        raise ProviderError(
            f"The provider calls itself {found or '(nothing)'}, not {key}. "
            "Use the issuer URL exactly as the provider shows it."
        )
    urls = {}
    for field, what in (
        ("authorization_endpoint", "sign-in page"),
        ("token_endpoint", "token endpoint"),
        ("jwks_uri", "key endpoint"),
    ):
        raw = doc.get(field)
        if not isinstance(raw, str) or not raw:
            raise ProviderError(f"The discovery document has no {field}.")
        urls[field] = check_url(raw, what, allow_query=True)
    responses = _strings(doc.get("response_types_supported"))
    if responses is not None and "code" not in responses:
        raise ProviderError("The provider doesn't offer the authorization code flow.")
    listed = _strings(doc.get("id_token_signing_alg_values_supported")) or ("RS256",)
    algs = tuple(a for a in listed if a in ALGS)
    if not algs:
        raise ProviderError(
            f"The provider signs ID tokens with {', '.join(listed)}; SecFlash needs RS256, "
            "PS256, ES256 or EdDSA."
        )
    methods = _strings(doc.get("token_endpoint_auth_methods_supported")) or ("client_secret_basic",)
    if "client_secret_basic" in methods:
        auth = "client_secret_basic"
    elif "client_secret_post" in methods:
        auth = "client_secret_post"
    else:
        raise ProviderError(
            "The provider's token endpoint takes neither client_secret_basic nor "
            "client_secret_post."
        )
    pkce = _strings(doc.get("code_challenge_methods_supported"))
    if pkce is not None and "S256" not in pkce:
        raise ProviderError("The provider doesn't offer PKCE with S256.")
    warnings = tuple(
        w for w in [http_warning(base), *(http_warning(u) for u in urls.values())] if w
    )
    disc = Discovery(
        issuer=found,
        authorization_endpoint=urls["authorization_endpoint"].url,
        token_endpoint=urls["token_endpoint"].url,
        jwks_uri=urls["jwks_uri"].url,
        auth_method=auth,
        algs=algs,
        pkce_methods=pkce,
        scopes=_strings(doc.get("scopes_supported")),
        warnings=tuple(dict.fromkeys(warnings)),
    )
    _discovery[key] = (time.monotonic(), disc)
    return disc


def jwks(disc: Discovery, *, fresh: bool = False) -> dict[str, Any]:
    hit = _jwks.get(disc.jwks_uri)
    if hit and not fresh and time.monotonic() - hit[0] < JWKS_TTL:
        return hit[1]
    if hit and fresh and time.monotonic() - hit[0] < JWKS_REFETCH_GAP:
        return hit[1]
    doc = _get_json(check_url(disc.jwks_uri, "key endpoint", allow_query=True), "The key list")
    if not isinstance(doc.get("keys"), list):
        raise ProviderError("The key list has no keys.")
    _jwks[disc.jwks_uri] = (time.monotonic(), doc)
    return doc


def pkce_pair(verifier: str) -> str:
    """The S256 code challenge for a verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_url(
    disc: Discovery, client_id: str, redirect_uri: str, state: str, nonce: str, verifier: str
) -> str:
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": SCOPES,
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce_pair(verifier),
            "code_challenge_method": "S256",
        }
    )
    sep = "&" if "?" in disc.authorization_endpoint else "?"
    return f"{disc.authorization_endpoint}{sep}{query}"


def exchange_code(
    disc: Discovery,
    client_id: str,
    client_secret: str,
    code: str,
    verifier: str,
    redirect_uri: str,
) -> str:
    """Swap the code for tokens at the token endpoint. Returns the ID token (the access token is
    never kept)."""
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    headers = {"Accept": "application/json"}
    if disc.auth_method == "client_secret_basic":
        pair = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    else:
        data |= {"client_id": client_id, "client_secret": client_secret}
    url = check_url(disc.token_endpoint, "token endpoint", allow_query=True)
    try:
        with _client(url) as c:
            resp = c.post(url.url, data=data, headers=headers)
    except EndpointBlocked as exc:
        raise ProviderError(f"The token endpoint: {exc}.") from exc
    except httpx.HTTPError as exc:
        raise ProviderError(f"Could not reach {url.host} ({type(exc).__name__}).") from exc
    if resp.status_code != 200:
        err = ""
        try:
            body = resp.json()
            err = str(body.get("error", ""))[:80] if isinstance(body, dict) else ""
        except ValueError:
            pass
        raise ProviderError(
            f"The provider refused the sign-in code (HTTP {resp.status_code}"
            + (f", {err}" if err else "")
            + ")."
        )
    token = _json(resp, "The token endpoint").get("id_token")
    if not isinstance(token, str) or not token:
        raise ProviderError("The provider sent no ID token (is the openid scope allowed?).")
    return token


def _pick_key(keys: list[Any], kid: str | None, alg: str) -> Any | None:
    family = "OKP" if alg == "EdDSA" else {"R": "RSA", "P": "RSA", "E": "EC"}[alg[0]]
    found = []
    for k in keys:
        if not isinstance(k, dict) or k.get("use", "sig") != "sig":
            continue
        if k.get("alg") and k["alg"] != alg:
            continue
        if kid is not None and k.get("kid") != kid:
            continue
        if kid is None and k.get("kty") != family:
            continue
        found.append(k)
    if len(found) != 1:
        return None
    try:
        return jwt.PyJWK(found[0], algorithm=alg).key
    except jwt.PyJWKError:
        return None


def _signing_key(disc: Discovery, kid: str | None, alg: str) -> Any:
    key = _pick_key(jwks(disc)["keys"], kid, alg)
    if key is None:
        # Providers rotate keys: an unknown kid gets one fresh look at the list.
        key = _pick_key(jwks(disc, fresh=True)["keys"], kid, alg)
    if key is None:
        raise ProviderError("The ID token is signed with a key the provider doesn't publish.")
    return key


def verify_id_token(token: str, disc: Discovery, client_id: str, nonce: str) -> dict[str, Any]:
    """The ID token's claims once its signature, issuer, audience, authorized party, times and
    nonce check out."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise ProviderError("The ID token is not a signed token.") from exc
    alg = str(header.get("alg", ""))
    if alg not in disc.algs:
        raise ProviderError(f"The ID token is signed with {alg or 'nothing'}, which isn't allowed.")
    kid = header.get("kid")
    key = _signing_key(disc, str(kid) if kid is not None else None, alg)
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=[alg],
            audience=client_id,
            issuer=disc.issuer,
            leeway=LEEWAY,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise ProviderError("The ID token has expired.") from exc
    except jwt.InvalidAudienceError as exc:
        raise ProviderError("The ID token is for another client ID.") from exc
    except jwt.InvalidIssuerError as exc:
        raise ProviderError("The ID token comes from another issuer.") from exc
    except jwt.InvalidSignatureError as exc:
        raise ProviderError("The ID token's signature is wrong.") from exc
    except jwt.ImmatureSignatureError as exc:
        raise ProviderError("The ID token is dated in the future (check the clocks).") from exc
    except jwt.InvalidTokenError as exc:
        raise ProviderError(f"The ID token is not valid ({type(exc).__name__}).") from exc
    aud = claims.get("aud")
    azp = claims.get("azp")
    if isinstance(aud, list) and len(aud) > 1 and azp is None:
        raise ProviderError("The ID token names several audiences but no authorized party.")
    if azp is not None and azp != client_id:
        raise ProviderError("The ID token was issued to another client ID.")
    if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
        raise ProviderError("The ID token's nonce doesn't match this sign-in.")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 255:
        raise ProviderError("The ID token has no usable subject.")
    return claims
