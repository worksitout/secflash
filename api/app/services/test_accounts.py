"""An app's two test accounts for the logged-in visit: checks and stores what an admin typed
(a login form, or a pasted cookie or Authorization value), says what is set without ever giving a
secret back, and hands the worker the decrypted accounts. Secrets are encrypted with the
install's key and never logged; Account's repr leaves them out.
Uses: app.models, app.security.crypto, core (targets, request_header), worker.jobs.entities.
Used by: app.routes.test_accounts, app.services (scans, app_address), worker.jobs.access.
"""

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, AppTestAccount
from app.security.crypto import decrypt, encrypt
from core.request_header import origin_of
from core.targets import TargetBlocked, check_url
from worker.jobs.entities import is_third_party

SLOTS = ("a", "b")
METHODS = ("form", "session")
MAX_SECRET = 8192
MAX_SELECTOR = 300
MIN_REDACT = 8  # shorter values ("1", "en") would blank ordinary text when hidden
SECRET_KEYS = ("password", "cookie", "authorization")
NOT_SET = (
    "Add two test accounts in App settings first: the logged-in visit signs in as each of them."
)


class AccountInvalid(ValueError):
    """What an admin typed can't be saved; the message says why."""


@dataclass(frozen=True)
class Account:
    """One test account as the worker uses it. Secrets never show in its repr."""

    slot: str
    method: str
    login_url: str = ""
    username: str = ""
    identifier: str = ""
    user_selector: str = ""
    pass_selector: str = ""
    submit_selector: str = ""
    api_origin: str = ""
    password: str = field(default="", repr=False)
    cookie: str = field(default="", repr=False)
    authorization: str = field(default="", repr=False)

    @property
    def label(self) -> str:
        return self.slot.upper()

    def cookie_pairs(self) -> list[tuple[str, str]]:
        return cookie_pairs(self.cookie)

    def secrets(self) -> list[str]:
        """Every value that must never be stored or logged, longest first."""
        found = [self.password, self.authorization, self.authorization.partition(" ")[2]]
        found += [value for _, value in self.cookie_pairs()]
        return sorted({s for s in found if len(s) >= MIN_REDACT}, key=len, reverse=True)

    def own_values(self) -> list[str]:
        """What marks an answer as this account's: its login name and its email or user ID."""
        return [v for v in dict.fromkeys((self.identifier, self.username)) if v]


def cookie_pairs(text: str) -> list[tuple[str, str]]:
    """A pasted Cookie header ("a=1; b=2") as (name, value) pairs."""
    pairs = []
    for part in text.split(";"):
        name, eq, value = part.strip().partition("=")
        if eq and name.strip():
            pairs.append((name.strip(), value.strip()))
    return pairs


def _one_line(value: str | None, what: str, limit: int) -> str:
    text = (value or "").strip()
    if len(text) > limit or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise AccountInvalid(f"{what} must be one line of plain text, at most {limit} characters.")
    return text


def _strip_name(value: str, name: str) -> str:
    """ "Cookie: a=1" as copied from the browser's tools becomes "a=1"."""
    head, colon, rest = value.partition(":")
    return rest.strip() if colon and head.strip().lower() == name else value


def _secrets(row: AppTestAccount | None) -> dict[str, str]:
    if row is None or not row.secret_enc:
        return {}
    try:
        data = json.loads(decrypt(row.secret_enc))
    except ValueError:  # the install's key changed: the admin types them again
        return {}
    return {k: str(v) for k, v in data.items() if k in SECRET_KEYS and v}


def _login_url(app: App, raw: str) -> str:
    url = raw.strip()
    host = (urlsplit(url).hostname or "").lower()
    if urlsplit(url).scheme not in ("http", "https") or not host:
        raise AccountInvalid("Give the login page's full address, starting with https://.")
    if is_third_party(host, app.host or ""):
        raise AccountInvalid(
            f"The login page must be on {app.host} or one of its subdomains. For a login hosted "
            "elsewhere, paste a session."
        )
    try:
        check_url(url, app.allowed_ports or [])
    except TargetBlocked as exc:
        raise AccountInvalid(f"That login page can't be visited: {exc}.") from exc
    return url


def _api_origin(app: App, raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if urlsplit(text).scheme not in ("http", "https") or not urlsplit(text).hostname:
        raise AccountInvalid("Give the API's address, starting with https://.")
    try:
        check_url(text, app.allowed_ports or [])
    except TargetBlocked as exc:
        raise AccountInvalid(f"That API address can't be visited: {exc}.") from exc
    return origin_of(text)


def row_for(db: Session, app_id: int, slot: str) -> AppTestAccount | None:
    return db.scalar(
        select(AppTestAccount).where(AppTestAccount.app_id == app_id, AppTestAccount.slot == slot)
    )


def store(db: Session, app: App, slot: str, body: dict[str, Any]) -> AppTestAccount:
    """Check and save one account. A secret left out (None) is kept; an empty one is cleared."""
    if slot not in SLOTS:
        raise AccountInvalid("The account is a or b.")
    if not app.url or not app.host:
        raise AccountInvalid("This app has no website address to sign in to.")
    method = str(body.get("method") or "form")
    if method not in METHODS:
        raise AccountInvalid("Sign in with a login form or a pasted session.")
    row = row_for(db, app.id, slot)
    secrets = _secrets(row) if row is not None and row.method == method else {}
    for key, name in (("password", ""), ("cookie", "cookie"), ("authorization", "authorization")):
        if body.get(key) is None:
            continue
        value = _one_line(str(body[key]), f"The {key}", MAX_SECRET)
        value = _strip_name(value, name) if name else value
        secrets.pop(key, None)
        if value:
            secrets[key] = value
    if row is None:
        row = AppTestAccount(app_id=app.id, slot=slot)
        db.add(row)
    row.method = method
    row.identifier = _one_line(body.get("identifier"), "The email or user ID", 255) or None
    for name in ("user_selector", "pass_selector", "submit_selector"):
        setattr(row, name, _one_line(body.get(name), "A selector", MAX_SELECTOR) or None)
    row.api_origin = _api_origin(app, str(body.get("api_origin") or "")) or None
    if method == "form":
        row.login_url = _login_url(app, str(body.get("login_url") or ""))
        row.username = _one_line(body.get("username"), "The login name", 255) or None
        secrets = {k: v for k, v in secrets.items() if k == "password"}
        if not row.username or "password" not in secrets:
            raise AccountInvalid("Give the account's login name and password.")
    else:
        row.login_url = row.username = None
        row.user_selector = row.pass_selector = row.submit_selector = None
        secrets = {k: v for k, v in secrets.items() if k != "password"}
        if "cookie" in secrets and not cookie_pairs(secrets["cookie"]):
            raise AccountInvalid("Write the cookie as name=value, several separated by ;.")
        if not secrets:
            raise AccountInvalid("Paste the session's cookie or its Authorization value.")
    row.secret_enc = encrypt(json.dumps(secrets))
    db.flush()
    return row


def remove(db: Session, app_id: int, slot: str) -> bool:
    row = row_for(db, app_id, slot)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def shown(row: AppTestAccount | None) -> dict[str, Any] | None:
    """One account as the dashboard gets it: what is set, never a secret."""
    if row is None:
        return None
    secrets = _secrets(row)
    return {
        "slot": row.slot,
        "method": row.method,
        "login_url": row.login_url,
        "username": row.username,
        "identifier": row.identifier,
        "user_selector": row.user_selector,
        "pass_selector": row.pass_selector,
        "submit_selector": row.submit_selector,
        "api_origin": row.api_origin,
        "password_set": "password" in secrets,
        "cookie_set": "cookie" in secrets,
        "authorization_set": "authorization" in secrets,
        "ready": _ready(row, secrets),
    }


def _ready(row: AppTestAccount, secrets: dict[str, str]) -> bool:
    if row.method == "form":
        return bool(row.login_url and row.username and secrets.get("password"))
    return bool(secrets.get("cookie") or secrets.get("authorization"))


def both(db: Session, app_id: int) -> dict[str, Any]:
    rows = {slot: row_for(db, app_id, slot) for slot in SLOTS}
    out = {slot: shown(row) for slot, row in rows.items()}
    return {**out, "ready": all(o is not None and o["ready"] for o in out.values())}


def both_ready(db: Session, app_id: int) -> bool:
    return bool(both(db, app_id)["ready"])


def load(db: Session, app: App) -> tuple[Account, Account] | None:
    """Both accounts, decrypted, for the worker; None unless both can sign in."""
    found = []
    for slot in SLOTS:
        row = row_for(db, app.id, slot)
        secrets = _secrets(row)
        if row is None or not _ready(row, secrets):
            return None
        found.append(
            Account(
                slot=slot,
                method=row.method,
                login_url=row.login_url or "",
                username=row.username or "",
                identifier=row.identifier or "",
                user_selector=row.user_selector or "",
                pass_selector=row.pass_selector or "",
                submit_selector=row.submit_selector or "",
                api_origin=row.api_origin or "",
                password=secrets.get("password", ""),
                cookie=secrets.get("cookie", ""),
                authorization=secrets.get("authorization", ""),
            )
        )
    return found[0], found[1]


def move(db: Session, app: App, old: str, new: str) -> None:
    """The app moved to a new address: login pages on the old one follow it."""
    for slot in SLOTS:
        row = row_for(db, app.id, slot)
        if row is None or not row.login_url:
            continue
        if row.login_url == old or row.login_url.startswith(old + "/"):
            row.login_url = new + row.login_url[len(old) :]
