"""Reads and writes app settings; secret ones are encrypted at rest and never returned.

Uses: app.models.Setting, app.security (crypto, passwords), core.coolify_site, core.firebase_key,
core.jira_site, core.repo_hosts, core.service_urls.
Used by: app.routes.settings, app.mcptools.danger, worker jobs.
"""

import re
from collections.abc import Mapping

from sqlalchemy.orm import Session

from app.models import Setting
from app.security.crypto import decrypt, encrypt
from app.security.passwords import verify_password
from core import firebase_key
from core.coolify_site import CoolifyUrlInvalid, clean_coolify_url
from core.jira_site import JiraSiteInvalid, clean_project, clean_site
from core.repo_hosts import RepoHostInvalid, clean_gitlab_url
from core.service_urls import (
    ServiceUrlInvalid,
    check_google_chat_url,
    check_matrix_room,
    clean_matrix_homeserver,
    clean_plane_url,
)

# Keys the dashboard may set. Secret ones are write-only from the API's side. The URLs are
# secret because they carry tokens (Telegram bot token, ntfy topic, healthchecks ping id).
SECRET_KEYS = {
    "google_api_key",
    "smtp_password",
    "webhook_url",
    "ntfy_url",
    "telegram_url",
    "slack_webhook_url",
    "discord_webhook_url",
    "teams_webhook_url",
    "pagerduty_key",
    "hetzner_token",
    "cloudflare_token",
    "supabase_token",
    "vercel_token",
    "digitalocean_token",
    "github_webhook_secret",
    "linear_api_key",
    "jira_api_token",
    "heartbeat_url",
    "github_token",
    "netlify_token",
    "render_token",
    "fly_token",
    "railway_token",
    # Firebase: a Google service account key file (JSON), not a token.
    "firebase_key",
    "gitlab_token",
    "bitbucket_token",
    # Hosting accounts added 2026-12-02. Stripe takes a restricted key only (check_value).
    "coolify_token",
    "neon_token",
    "stripe_key",
    "tailscale_token",
    # Matrix (a bot user's access token), Google Chat (the space's webhook address, which holds
    # its key and token), Plane (an API key) and Asana (a personal access token).
    "matrix_access_token",
    "googlechat_webhook_url",
    "plane_api_key",
    "asana_token",
}
PLAIN_KEYS = {
    "vercel_team_id",
    "linear_team_id",
    "jira_site",
    "jira_email",
    "jira_project_key",
    "jira_issue_type",
    "smtp_provider",
    "smtp_host",
    "smtp_port",
    "smtp_security",
    "smtp_user",
    "smtp_from",
    "alert_email_to",
    "alerts_enabled",
    # A self-hosted GitLab's address; empty: gitlab.com. The GitLab token is sent there.
    "gitlab_url",
    # Bitbucket Cloud: the Atlassian account's email (API tokens sign in with it) and the
    # workspace whose repos are listed.
    "bitbucket_email",
    "bitbucket_workspace",
    # A self-hosted Coolify's address; empty: Coolify Cloud. The Coolify token is sent there.
    "coolify_url",
    # The OAuth client ID, when the Tailscale secret is an OAuth client's (tskey-client-).
    "tailscale_client_id",
    # Matrix: the homeserver's client address (the token is sent there) and the room.
    "matrix_homeserver",
    "matrix_room_id",
    # Plane: a self-hosted address (empty: Plane Cloud), the workspace slug and the project
    # (its identifier, SEC, or its ID). Asana: the project's ID.
    "plane_url",
    "plane_workspace",
    "plane_project",
    "asana_project_id",
}
SMTP_SECURITY = ("starttls", "ssl", "none")


class SettingInvalid(ValueError):
    """A value the setting can't take; the message says what it can."""


def check_value(key: str, value: str) -> None:
    """Refuse values a setting can't take. Empty always clears a setting back to its default."""
    if value == "":
        return
    if key == "smtp_security" and value not in SMTP_SECURITY:
        raise SettingInvalid("Security is starttls, ssl or none.")
    if key == "smtp_port" and not (value.isdigit() and 0 < int(value) < 65536):
        raise SettingInvalid("Port is a number from 1 to 65535.")

    try:
        if key == "jira_site":
            clean_site(value)
        if key == "jira_project_key":
            clean_project(value)
    except JiraSiteInvalid as exc:
        raise SettingInvalid(str(exc)) from exc
    if key == "jira_email" and not re.fullmatch(r"[^@\s:]+@[^@\s:]+", value):
        raise SettingInvalid("The Jira email is the address of the account that made the token.")
    if key == "jira_issue_type" and not re.fullmatch(r"[\w .\-\[\]]{1,64}", value):
        raise SettingInvalid("An issue type looks like Task.")
    if key == "gitlab_url":
        try:
            # With DNS: an address that points inside the network is refused before it is saved.
            clean_gitlab_url(value, resolve=True)
        except RepoHostInvalid as exc:
            raise SettingInvalid(str(exc)) from exc
    if key == "coolify_url":
        try:
            # With DNS: an address that points inside the network is refused before it is saved.
            clean_coolify_url(value, resolve=True)
        except CoolifyUrlInvalid as exc:
            raise SettingInvalid(str(exc)) from exc
    if key == "stripe_key" and not re.fullmatch(r"rk_(live|test)_[A-Za-z0-9]{10,}", value):
        raise SettingInvalid(
            "Use a restricted key: it starts with rk_live_ or rk_test_. Never the secret key "
            "(sk_) or the publishable key (pk_)."
        )
    if key == "tailscale_client_id" and not re.fullmatch(r"[A-Za-z0-9_-]{4,100}", value):
        raise SettingInvalid("A Tailscale OAuth client ID is letters and digits, like k123CNTRL.")
    if key == "bitbucket_email" and not re.fullmatch(r"[^@\s:]+@[^@\s:]+", value):
        raise SettingInvalid(
            "The Bitbucket email is the address of the account that made the token."
        )
    if key == "bitbucket_workspace" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", value):
        raise SettingInvalid("A Bitbucket workspace is the name in its address: acme.")
    if key == "linear_team_id" and not re.fullmatch(r"[\w-]{1,64}", value):
        raise SettingInvalid("A Linear team is its key (ENG) or its ID.")
    _check_chat_tracker(key, value)
    if key == "firebase_key":
        try:
            firebase_key.parse(value)
        except firebase_key.KeyInvalid as exc:
            raise SettingInvalid(str(exc)) from exc


def _check_chat_tracker(key: str, value: str) -> None:
    """Matrix, Google Chat, Plane and Asana. A typed address gets the SSRF check with DNS."""
    try:
        if key == "matrix_homeserver":
            clean_matrix_homeserver(value, resolve=True)
        if key == "plane_url":
            clean_plane_url(value, resolve=True)
        if key == "googlechat_webhook_url":
            check_google_chat_url(value)
        if key == "matrix_room_id":
            check_matrix_room(value)
    except ServiceUrlInvalid as exc:
        raise SettingInvalid(str(exc)) from exc
    if key == "plane_workspace" and not re.fullmatch(r"[a-z0-9_-]{1,48}", value):
        raise SettingInvalid("A Plane workspace is the name in its address: app.plane.so/acme.")
    if key == "plane_project" and not re.fullmatch(r"[A-Za-z0-9-]{1,36}", value):
        raise SettingInvalid("A Plane project is its identifier (SEC) or its ID.")
    if key == "asana_project_id" and not re.fullmatch(r"\d{1,30}", value):
        raise SettingInvalid("An Asana project ID is the long number in the project's address.")


def clean_values(body: Mapping[str, str], password_hash: str) -> dict[str, str]:
    """The values to save, trimmed, after every check a save goes through, whoever asks (the
    dashboard's Settings, the MCP set_secret tool): only known settings, each one a value it can
    take, and never the login password of the person saving (`password_hash`) as a key. Raises
    SettingInvalid; its message never repeats a value."""
    unknown = set(body) - PLAIN_KEYS - SECRET_KEYS
    if unknown:
        raise SettingInvalid(f"unknown settings: {sorted(unknown)}")
    values = {k: v.strip()[:4000] for k, v in body.items()}
    for k, v in values.items():
        check_value(k, v)
    # Browsers fill the saved login password into password fields, even with autocomplete off.
    if any(v and k in SECRET_KEYS and verify_password(password_hash, v) for k, v in values.items()):
        raise SettingInvalid(
            "That's your SecFlash login password, not a key. Your browser probably filled it in."
        )
    return values


# Matrix and Plane: an address setting, the token sent there, and how the address is written
# when compared.
_HOST_TOKENS = (
    ("matrix_homeserver", "matrix_access_token", clean_matrix_homeserver),
    ("plane_url", "plane_api_key", clean_plane_url),
)


def moved_host_tokens(db: Session, values: Mapping[str, str]) -> list[str]:
    """The tokens to forget because their host's address is changing in this save and no new
    token came with it: a saved GitLab, Coolify, Matrix or Plane token is never sent to an
    address it wasn't saved for."""
    return _moved_gitlab(db, values) + _moved_coolify(db, values) + _moved_chat_trackers(db, values)


def _moved_gitlab(db: Session, values: Mapping[str, str]) -> list[str]:
    if "gitlab_url" not in values or values.get("gitlab_token"):
        return []
    try:
        old = clean_gitlab_url(get_setting(db, "gitlab_url") or "https://gitlab.com")
        new = clean_gitlab_url(values["gitlab_url"] or "https://gitlab.com")
    except RepoHostInvalid:
        return ["gitlab_token"]
    return ["gitlab_token"] if old != new and is_set(db, "gitlab_token") else []


def _moved_chat_trackers(db: Session, values: Mapping[str, str]) -> list[str]:
    out = []
    for address, token, clean in _HOST_TOKENS:
        if address not in values or values.get(token):
            continue
        before = get_setting(db, address)
        if address == "matrix_homeserver" and not before:
            continue  # no homeserver yet: the token was never sent anywhere
        try:
            moved = clean(before) != clean(values[address])
        except ServiceUrlInvalid:
            moved = True
        if moved and is_set(db, token):
            out.append(token)
    return out


def _moved_coolify(db: Session, values: Mapping[str, str]) -> list[str]:
    if "coolify_url" not in values or values.get("coolify_token"):
        return []
    try:
        old = clean_coolify_url(get_setting(db, "coolify_url"))
        new = clean_coolify_url(values["coolify_url"])
    except CoolifyUrlInvalid:
        return ["coolify_token"]
    return ["coolify_token"] if old != new and is_set(db, "coolify_token") else []


def smtp_security(db: Session) -> str:
    """How to talk to the mail server: the saved choice, or for installs from before it was a
    setting, what the server did then (port 465 is SSL/TLS, every other port STARTTLS)."""
    saved = get_setting(db, "smtp_security")
    if saved in SMTP_SECURITY:
        return saved
    return "ssl" if get_setting(db, "smtp_port", "587") == "465" else "starttls"


def get_setting(db: Session, key: str, default: str = "") -> str:
    row = db.get(Setting, key)
    if row is None or row.value == "":
        return default
    return decrypt(row.value) if row.is_secret else row.value


def set_setting(db: Session, key: str, value: str, *, secret: bool | None = None) -> None:
    """Save a setting; secret ones (SECRET_KEYS, or secret=True for settings with their own
    route, like the sign-in provider's client secret) are encrypted."""
    secret = key in SECRET_KEYS if secret is None else secret
    stored = encrypt(value) if (secret and value) else value
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=stored, is_secret=secret))
    else:
        row.value = stored
        row.is_secret = secret
    db.flush()


def is_set(db: Session, key: str) -> bool:
    row = db.get(Setting, key)
    return row is not None and row.value != ""
