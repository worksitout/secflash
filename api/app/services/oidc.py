"""Sign in with your provider (OpenID Connect, bring your own keys): the admin's settings, the
trip to the provider and back, and the linked provider accounts.

Optional: with no issuer, client ID and secret saved, nothing here is reachable and no button
shows. The provider only signs in people who already have a SecFlash account and linked it from
Settings -> Account while logged in (issuer + subject in user_identities); nothing is matched
by email. Two-factor still follows (app.routes.auth.two_factor).
Each trip is one oidc_logins row: state (hashed), nonce, PKCE verifier (encrypted) and a hash of
a random cookie for this browser, five minutes, deleted when the callback takes it.
Uses: app.services.oidc_provider, app.services.settings, app.security.crypto, app.models.
Used by: app.routes.oidc, app.routes.sessions.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import OidcLogin, UserIdentity
from app.security.crypto import decrypt, encrypt
from app.services import oidc_provider as provider
from app.services.settings import get_setting, set_setting
from core.config import get_settings

LIFETIME = timedelta(minutes=5)
COOKIE = "secflash_oidc"
COOKIE_PATH = "/api/auth/oidc"
CALLBACK_PATH = "/api/auth/oidc/callback"
KEYS = ("oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_label")
LABEL_CAP = 60

# Known issuers, for the default button label.
KNOWN = (
    ("accounts.google.com", "Google"),
    ("login.microsoftonline.com", "Microsoft"),
    ("gitlab.com", "GitLab"),
    ("zitadel", "Zitadel"),
    ("authentik", "Authentik"),
    ("keycloak", "Keycloak"),
    ("auth0.com", "Auth0"),
    ("okta.com", "Okta"),
)


@dataclass(frozen=True)
class Config:
    issuer: str
    client_id: str
    client_secret: str
    label: str

    @property
    def name(self) -> str:
        """The provider's name, for "via Google" and "Link Google"."""
        return provider_name(self.label, self.issuer)


def guess_name(issuer: str) -> str:
    host = (urlsplit(issuer.strip()).hostname or "").lower()
    path = urlsplit(issuer.strip()).path.lower()
    for needle, name in KNOWN:
        if needle in host or needle in path:
            return name
    return host or "your provider"


def default_label(issuer: str) -> str:
    return f"Sign in with {guess_name(issuer)}"


def provider_name(label: str, issuer: str) -> str:
    label = label.strip()
    if not label:
        return guess_name(issuer)
    for prefix in ("Sign in with ", "Log in with ", "Continue with "):
        if label.lower().startswith(prefix.lower()) and len(label) > len(prefix):
            return label[len(prefix) :]
    return label


def redirect_uri() -> str:
    return get_settings().secflash_base_url.rstrip("/") + CALLBACK_PATH


def load_config(db: Session) -> Config | None:
    """The saved provider, or None when any of issuer, client ID and secret is missing."""
    issuer = get_setting(db, "oidc_issuer")
    client_id = get_setting(db, "oidc_client_id")
    secret = get_setting(db, "oidc_client_secret")
    if not (issuer and client_id and secret):
        return None
    label = get_setting(db, "oidc_label") or default_label(issuer)
    return Config(issuer, client_id, secret, label)


def save_settings(
    db: Session, *, issuer: str, client_id: str, client_secret: str | None, label: str
) -> list[str]:
    """Save the admin's settings (client_secret None: keep the saved one). Returns the names of
    the fields that changed (never a value)."""
    issuer, client_id, label = issuer.strip(), client_id.strip(), label.strip()
    if issuer:
        provider.check_url(issuer, "issuer URL")
    if any(ch.isspace() for ch in client_id):
        raise provider.ProviderError("The client ID has no spaces in it.")
    if len(label) > LABEL_CAP:
        raise provider.ProviderError(f"The button label is at most {LABEL_CAP} characters.")
    changed = []
    new = {"oidc_issuer": issuer, "oidc_client_id": client_id, "oidc_label": label}
    names = {"oidc_issuer": "issuer", "oidc_client_id": "client ID", "oidc_label": "label"}
    for key, value in new.items():
        if get_setting(db, key) != value:
            set_setting(db, key, value, secret=False)
            changed.append(names[key])
    if client_secret is not None and client_secret.strip() != get_setting(db, "oidc_client_secret"):
        set_setting(db, "oidc_client_secret", client_secret.strip(), secret=True)
        changed.append("client secret")
    provider.clear_cache()
    return changed


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def safe_next(path: str) -> str:
    """A page on this site to return to (never another origin), else ""."""
    path = path.strip()
    if not path.startswith("/") or path.startswith(("//", "/\\")) or len(path) > 2048:
        return ""
    if any(ord(ch) < 32 for ch in path):
        return ""
    return path


@dataclass(frozen=True)
class Started:
    url: str
    # The value of the browser cookie that ties the callback to this browser.
    browser: str


def start(
    db: Session, cfg: Config, *, purpose: str, user_id: int | None = None, next_path: str = ""
) -> Started:
    """Make the trip's row and the provider's sign-in URL. Raises ProviderError when the
    provider's discovery can't be read."""
    disc = provider.discover(cfg.issuer)
    db.execute(delete(OidcLogin).where(OidcLogin.expires_at < utcnow()))
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, browser = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
    db.add(
        OidcLogin(
            state_hash=_hash(state),
            browser_hash=_hash(browser),
            nonce=nonce,
            verifier_enc=encrypt(verifier),
            purpose=purpose,
            user_id=user_id,
            next_path=safe_next(next_path),
            expires_at=utcnow() + LIFETIME,
        )
    )
    db.flush()
    url = provider.authorize_url(disc, cfg.client_id, redirect_uri(), state, nonce, verifier)
    return Started(url=url, browser=browser)


@dataclass(frozen=True)
class Trip:
    purpose: str
    user_id: int | None
    next_path: str
    nonce: str
    verifier: str


def take(db: Session, state: str, browser: str | None) -> Trip | None:
    """The trip for this state, once: the row is deleted whatever happens next. None when there
    is no such trip, it expired, or it was started in another browser."""
    if not state or len(state) > 256:
        return None
    row = db.scalar(select(OidcLogin).where(OidcLogin.state_hash == _hash(state)).with_for_update())
    if row is None:
        return None
    trip = Trip(row.purpose, row.user_id, row.next_path, row.nonce, decrypt(row.verifier_enc))
    expired, browser_hash = row.expires_at < utcnow(), row.browser_hash
    db.delete(row)
    db.flush()
    if expired or not hmac.compare_digest(browser_hash, _hash(browser or "")):
        return None
    return trip


@dataclass(frozen=True)
class Verified:
    issuer: str
    subject: str


def finish(cfg: Config, trip: Trip, code: str) -> Verified:
    """Swap the code for the ID token and verify it. Raises ProviderError."""
    if not code or len(code) > 4096:
        raise provider.ProviderError("The provider sent no sign-in code.")
    disc = provider.discover(cfg.issuer)
    token = provider.exchange_code(
        disc, cfg.client_id, cfg.client_secret, code, trip.verifier, redirect_uri()
    )
    claims = provider.verify_id_token(token, disc, cfg.client_id, trip.nonce)
    return Verified(issuer=str(claims["iss"]), subject=str(claims["sub"]))


def identity_of(db: Session, issuer: str, subject: str) -> UserIdentity | None:
    return db.scalar(
        select(UserIdentity).where(UserIdentity.issuer == issuer, UserIdentity.subject == subject)
    )


def link_of(db: Session, user_id: int, cfg: Config | None) -> UserIdentity | None:
    """The person's link to the configured provider (any trailing slash on the issuer)."""
    if cfg is None:
        return None
    rows = db.scalars(select(UserIdentity).where(UserIdentity.user_id == user_id))
    return next((r for r in rows if provider.same_issuer(r.issuer, cfg.issuer)), None)
