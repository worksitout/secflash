"""Sign in with your provider (OpenID Connect, bring your own keys), under /api/auth/oidc.

- GET /public: is it set up, and the button label (the login page; no login needed).
- POST /start: the provider's sign-in URL for this browser (login; `next` is the page to return
  to, such as the MCP consent page). GET /callback: the provider sends the browser back here.
- POST /link, DELETE /link, GET /me: link, unlink and see your own provider account (logged in).
- GET/PUT /settings, POST /test: the admin's settings and the discovery check (admins only).
- GET /links, DELETE /links/{user_id}: everyone's links; an admin removes one.
Nothing configured: /start, /link and /callback answer 404 and the button doesn't show.
The provider only signs in people who linked it (no sign-up, no matching by email), and after it
the person still gives their authenticator code (POST /api/auth/two-factor), with the same
lockout; failed callbacks count toward the login limit by address.
Uses: app.services.oidc, app.services.oidc_provider, app.security, app.models.
Used by: app.main (web: LoginPage, ProviderLinkCard, ProviderLoginCard, UsersTab).
"""

from datetime import datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db, utcnow
from app.deps import admin_user, client_ip, current_user
from app.models import User, UserIdentity
from app.security import ratelimit
from app.security.sessions import create_session, set_cookie, user_agent
from app.services import oidc
from app.services import oidc_provider as provider
from app.services.actor import person_name
from app.services.events import log_event
from app.services.settings import get_setting, is_set
from core.config import get_settings

router = APIRouter(prefix="/api/auth/oidc", tags=["auth"])

NOT_SET_UP = "Sign in with your provider is not set up."
LOCKED = "too many tries, wait 15 minutes"


class ProviderPublic(BaseModel):
    enabled: bool
    # The button text, e.g. "Sign in with Google" ("" when not set up).
    label: str
    # The provider's name, e.g. "Google" (for "Link Google").
    name: str


class StartIn(BaseModel):
    # A page on this site to come back to after the login (e.g. the MCP consent page).
    next: str = Field(default="", max_length=2048)


class StartOut(BaseModel):
    url: str


class MyLink(BaseModel):
    enabled: bool
    name: str
    linked: bool
    linked_at: datetime | None
    last_used_at: datetime | None


class ProviderSettings(BaseModel):
    issuer: str
    client_id: str
    # Never the secret itself.
    client_secret_set: bool
    # As saved ("" uses default_label).
    label: str
    default_label: str
    # What to paste at the provider.
    redirect_uri: str
    # Issuer, client ID and secret are all set: the button shows.
    enabled: bool
    # Plain http on the LAN, said plainly.
    warning: str


class ProviderSettingsIn(BaseModel):
    issuer: str = Field(default="", max_length=512)
    client_id: str = Field(default="", max_length=255)
    # None keeps the saved secret; "" removes it.
    client_secret: str | None = Field(default=None, max_length=4000)
    label: str = Field(default="", max_length=oidc.LABEL_CAP)


class ProviderCheck(BaseModel):
    name: str
    ok: bool
    message: str


class ProviderTestOut(BaseModel):
    ok: bool
    message: str
    checks: list[ProviderCheck]


class LinkOut(BaseModel):
    user_id: int
    email: str
    issuer: str
    # Linked to the issuer saved now (links to an earlier issuer no longer sign in).
    current: bool
    linked_at: datetime
    last_used_at: datetime | None


def _config(db: Session) -> oidc.Config:
    cfg = oidc.load_config(db)
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_SET_UP)
    return cfg


def _cookie(response: Response, browser: str) -> None:
    response.set_cookie(
        oidc.COOKIE,
        browser,
        max_age=int(oidc.LIFETIME.total_seconds()),
        httponly=True,
        secure=get_settings().cookie_secure,
        # Lax, not Strict: the provider sends the browser back with a top-level GET from its own
        # site, and a Strict cookie would stay behind. It only names this trip, never a login.
        samesite="lax",
        path=oidc.COOKIE_PATH,
    )


def _started(
    db: Session,
    cfg: oidc.Config,
    response: Response,
    *,
    purpose: str,
    user_id: int | None = None,
    next_path: str = "",
) -> StartOut:
    try:
        started = oidc.start(db, cfg, purpose=purpose, user_id=user_id, next_path=next_path)
    except provider.ProviderError as exc:
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Could not reach {cfg.name}: {exc}"
        ) from exc
    db.commit()
    _cookie(response, started.browser)
    return StartOut(url=started.url)


@router.get("/public", response_model=ProviderPublic)
def public(db: Session = Depends(get_db)) -> ProviderPublic:
    cfg = oidc.load_config(db)
    if cfg is None:
        return ProviderPublic(enabled=False, label="", name="")
    return ProviderPublic(enabled=True, label=cfg.label, name=cfg.name)


@router.post("/start", response_model=StartOut)
def start_login(
    request: Request,
    response: Response,
    body: StartIn | None = None,
    db: Session = Depends(get_db),
) -> StartOut:
    cfg = _config(db)
    if ratelimit.is_locked(db, "", client_ip(request)):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, LOCKED)
    return _started(db, cfg, response, purpose="login", next_path=body.next if body else "")


@router.post("/link", response_model=StartOut)
def start_link(
    response: Response, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> StartOut:
    """Link your provider account: you are logged in (password and two-factor), then go through
    the provider once."""
    cfg = _config(db)
    if oidc.link_of(db, user.id, cfg) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"your {cfg.name} account is already linked")
    return _started(db, cfg, response, purpose="link", user_id=user.id)


def _back(path: str, **query: str) -> RedirectResponse:
    resp = RedirectResponse(f"{path}?{urlencode(query)}", status_code=status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(oidc.COOKIE, path=oidc.COOKIE_PATH)
    return resp


@router.get("/callback", include_in_schema=False)
def callback(
    request: Request,
    state: str = "",
    code: str = "",
    error: str = "",
    db: Session = Depends(get_db),
    browser: str | None = Cookie(default=None, alias=oidc.COOKIE),
) -> RedirectResponse:
    """Where the provider sends the browser back. Never answers with an error page: it goes
    back to the login page (or Settings -> Account when linking) with a short reason."""
    cfg = _config(db)
    ip = client_ip(request)
    if ratelimit.is_locked(db, "", ip):
        return _back("/login", provider_error="locked")
    trip = oidc.take(db, state, browser)
    if trip is None:
        ratelimit.record_attempt(db, "", ip, False, stage="provider, unknown or used sign-in")
        db.commit()
        return _back("/login", provider_error="expired")
    page = "/settings/account" if trip.purpose == "link" else "/login"
    if error:
        db.commit()  # the trip is spent; a cancel at the provider isn't a failed login
        return _back(page, provider_error="cancelled")
    try:
        found = oidc.finish(cfg, trip, code)
    except provider.ProviderError as exc:
        ratelimit.record_attempt(db, "", ip, False, stage=f"provider: {exc}")
        db.commit()
        return _back(page, provider_error="failed")
    if trip.purpose == "link":
        return _link(db, cfg, trip, found)
    ident = oidc.identity_of(db, found.issuer, found.subject)
    user = db.get(User, ident.user_id) if ident else None
    if ident is None or user is None:
        ratelimit.record_attempt(db, "", ip, False, stage=f"provider, not linked: {cfg.name}")
        db.commit()
        return _back("/login", provider_error="not_linked")
    if ratelimit.is_locked(db, user.email, ip):
        db.commit()
        return _back("/login", provider_error="locked")
    ident.last_used_at = utcnow()
    # Half a login, like after the password: only POST /api/auth/two-factor finishes it.
    token = create_session(
        db, user, mfa_passed=False, ip=ip, user_agent=user_agent(request), method="oidc"
    )
    db.commit()
    query = {"provider": "code"}
    if trip.next_path:
        query["next"] = trip.next_path
    resp = _back("/login", **query)
    set_cookie(resp, token, mfa_passed=False)
    return resp


def _link(db: Session, cfg: oidc.Config, trip: oidc.Trip, found: oidc.Verified) -> RedirectResponse:
    page = "/settings/account"
    user = db.get(User, trip.user_id) if trip.user_id is not None else None
    if user is None:
        db.commit()
        return _back(page, provider_error="failed")
    taken = oidc.identity_of(db, found.issuer, found.subject)
    if taken is not None and taken.user_id != user.id:
        log_event(
            db,
            "login_failed",
            f"{person_name(user)} tried to link a {cfg.name} account that is linked to someone "
            "else",
            actor="user",
            user=user,
        )
        db.commit()
        return _back(page, provider_error="taken")
    if taken is None:
        if oidc.link_of(db, user.id, cfg) is not None:
            db.commit()
            return _back(page, provider_error="already_linked")
        db.add(UserIdentity(user_id=user.id, issuer=found.issuer, subject=found.subject))
        log_event(
            db,
            "oidc_linked",
            f"{person_name(user)} linked their {cfg.name} account",
            actor="user",
            user=user,
        )
    db.commit()
    return _back(page, provider="linked")


@router.get("/me", response_model=MyLink)
def my_link(db: Session = Depends(get_db), user: User = Depends(current_user)) -> MyLink:
    cfg = oidc.load_config(db)
    link = oidc.link_of(db, user.id, cfg)
    return MyLink(
        enabled=cfg is not None,
        name=cfg.name if cfg else "",
        linked=link is not None,
        linked_at=link.created_at if link else None,
        last_used_at=link.last_used_at if link else None,
    )


@router.delete("/link", status_code=204)
def unlink(db: Session = Depends(get_db), user: User = Depends(current_user)) -> None:
    """Unlink your provider account (every link of yours, also to an earlier issuer)."""
    rows = list(db.scalars(select(UserIdentity).where(UserIdentity.user_id == user.id)))
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no provider account is linked")
    for r in rows:
        db.delete(r)
    name = oidc.provider_name(get_setting(db, "oidc_label"), get_setting(db, "oidc_issuer"))
    log_event(
        db, "oidc_unlinked", f"{person_name(user)} unlinked their {name} account", actor="user"
    )
    db.commit()


def _settings_out(db: Session) -> ProviderSettings:
    issuer = get_setting(db, "oidc_issuer")
    warning = ""
    if issuer:
        try:
            warning = provider.http_warning(provider.check_url(issuer, "issuer URL"))
        except provider.ProviderError as exc:
            warning = str(exc)
    return ProviderSettings(
        issuer=issuer,
        client_id=get_setting(db, "oidc_client_id"),
        client_secret_set=is_set(db, "oidc_client_secret"),
        label=get_setting(db, "oidc_label"),
        default_label=oidc.default_label(issuer) if issuer else "Sign in with your provider",
        redirect_uri=oidc.redirect_uri(),
        enabled=oidc.load_config(db) is not None,
        warning=warning,
    )


@router.get("/settings", response_model=ProviderSettings)
def read_settings(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> ProviderSettings:
    return _settings_out(db)


@router.put("/settings", response_model=ProviderSettings)
def update_settings(
    body: ProviderSettingsIn, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> ProviderSettings:
    try:
        changed = oidc.save_settings(
            db,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret=body.client_secret,
            label=body.label,
        )
    except provider.ProviderError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if changed:
        log_event(
            db,
            "oidc_settings_changed",
            f"Sign in with your provider changed by {person_name(user)}: {', '.join(changed)}",
            actor="user",
            data={"fields": changed},
        )
    db.commit()
    return _settings_out(db)


@router.post("/test", response_model=ProviderTestOut)
def test_provider(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> ProviderTestOut:
    """Read the saved issuer's discovery document and key list, and say what was found."""
    issuer = get_setting(db, "oidc_issuer")
    if not issuer:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Save the issuer URL first.")
    try:
        disc = provider.discover(issuer, fresh=True)
        keys = provider.jwks(disc, fresh=True)["keys"]
    except provider.ProviderError as exc:
        return ProviderTestOut(ok=False, message=str(exc), checks=[])
    pkce = (
        "S256 listed"
        if disc.pkce_methods
        else "not listed in the discovery document; SecFlash sends S256 anyway"
    )
    scopes = disc.scopes
    missing = [s for s in provider.SCOPES.split() if scopes is not None and s not in scopes]
    checks = [
        ProviderCheck(name="Discovery", ok=True, message=provider.discovery_url(issuer)),
        ProviderCheck(name="Issuer", ok=True, message=disc.issuer),
        ProviderCheck(name="Sign-in page", ok=True, message=disc.authorization_endpoint),
        ProviderCheck(
            name="Token endpoint", ok=True, message=f"{disc.token_endpoint} ({disc.auth_method})"
        ),
        ProviderCheck(
            name="Signing keys",
            ok=bool(keys),
            message=f"{len(keys)} key(s), {', '.join(disc.algs)}",
        ),
        ProviderCheck(name="PKCE", ok=True, message=pkce),
        ProviderCheck(
            name="Scopes",
            ok=not missing,
            message=f"not listed: {', '.join(missing)}"
            if missing
            else f"{provider.SCOPES} offered",
        ),
        *(ProviderCheck(name="Plain http", ok=False, message=w) for w in disc.warnings),
    ]
    ok = all(c.ok for c in checks if c.name != "Plain http")
    message = "The provider answers and looks right." if ok else "The provider answers, see below."
    if not is_set(db, "oidc_client_secret") or not get_setting(db, "oidc_client_id"):
        message += " Add the client ID and secret to turn the button on."
    return ProviderTestOut(ok=ok, message=message, checks=checks)


@router.get("/links", response_model=list[LinkOut])
def links(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> list[LinkOut]:
    issuer = get_setting(db, "oidc_issuer")
    rows = db.execute(
        select(UserIdentity, User.email)
        .join(User, User.id == UserIdentity.user_id)
        .order_by(UserIdentity.id)
    ).all()
    return [
        LinkOut(
            user_id=r.user_id,
            email=email,
            issuer=r.issuer,
            current=bool(issuer) and provider.same_issuer(r.issuer, issuer),
            linked_at=r.created_at,
            last_used_at=r.last_used_at,
        )
        for r, email in rows
    ]


@router.delete("/links/{user_id}", status_code=204)
def remove_link(
    user_id: int, db: Session = Depends(get_db), me: User = Depends(admin_user)
) -> None:
    target = db.get(User, user_id)
    rows = list(db.scalars(select(UserIdentity).where(UserIdentity.user_id == user_id)))
    if target is None or not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no provider account is linked")
    for r in rows:
        db.delete(r)
    name = oidc.provider_name(get_setting(db, "oidc_label"), get_setting(db, "oidc_issuer"))
    log_event(
        db,
        "oidc_unlinked",
        f"{person_name(me)} unlinked {person_name(target)}'s {name} account",
        actor="user",
        data={"user_id": target.id},
    )
    db.commit()
