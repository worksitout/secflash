"""The alert channels themselves: one function per channel that sends one message (email over
SMTP with the security picked in Settings: STARTTLS, SSL/TLS or none; ntfy, Telegram, a plain
JSON webhook, Slack, Discord, Teams and PagerDuty; Matrix and Google Chat in
worker.jobs.chat_channels), each "off" when it isn't set up in Integrations. Which alert goes
where and when is worker.jobs.deliver's part.
PagerDuty has one rule for keys: an incident carries the key of what it is about (an app or a
server being down, else the alert), and whatever ends it sends a resolve with that key.

Uses: smtplib, httpx, app.services.settings, worker.jobs.chat_channels.
Used by: worker.jobs (deliver, digest, followup).
"""

import smtplib
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.services.alerts import REMINDER
from app.services.settings import get_setting, smtp_security
from worker.jobs.chat_channels import send_google_chat, send_matrix

DISCORD_LIMIT = 2000
PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"
PAGE_ALWAYS = {"app_down", "server_down"}
PAGE_RESOLVES = {"app_up", "server_up"}
SERVER_PAGE = "/servers/"  # a server's down and back-up alerts link to its page


@dataclass
class Message:
    """One message to send: an alert, or a bundle of held alerts."""

    title: str
    kind: str
    body: str
    payload: dict[str, Any] = field(default_factory=dict)
    severity: str | None = None


def send_email(db: Session, msg: Message) -> str:
    return send_mail(db, get_setting(db, "alert_email_to"), f"[SecFlash] {msg.title}", msg.body)


def send_mail(db: Session, to: str, subject: str, body: str) -> str:
    """One plain-text email through the mail server in Settings. "off" when there is none."""
    host = get_setting(db, "smtp_host")
    if not host or not to:
        return "off"
    port = int(get_setting(db, "smtp_port", "587") or 587)
    user = get_setting(db, "smtp_user")
    password = get_setting(db, "smtp_password")
    sender = get_setting(db, "smtp_from") or user or to
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to
    msg.set_content(body)
    ctx = ssl.create_default_context()
    security = smtp_security(db)
    if security == "ssl":
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=20) as s:
            if user:
                s.login(user, password)
            s.send_message(msg)
        return "sent"
    with smtplib.SMTP(host, port, timeout=20) as s:
        if security == "starttls":
            s.starttls(context=ctx)
        # "none": plain SMTP, for a mail server on this machine or a private network only.
        if user:
            s.login(user, password)
        s.send_message(msg)
    return "sent"


def send_ntfy(db: Session, msg: Message, client: httpx.Client) -> str:
    url = get_setting(db, "ntfy_url")  # https://ntfy.sh/<topic>
    if not url:
        return "off"
    r = client.post(
        url,
        content=msg.body.encode(),
        headers={"Title": f"SecFlash: {msg.title}"[:200], "Tags": msg.kind},
    )
    r.raise_for_status()
    return "sent"


def send_telegram(db: Session, msg: Message, client: httpx.Client) -> str:
    # https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>
    url = get_setting(db, "telegram_url")
    if not url:
        return "off"
    r = client.post(url, json={"text": msg.body})
    r.raise_for_status()
    return "sent"


def send_webhook(db: Session, msg: Message, client: httpx.Client) -> str:
    url = get_setting(db, "webhook_url")  # any URL that takes a JSON POST
    if not url:
        return "off"
    r = client.post(url, json=msg.payload)
    r.raise_for_status()
    return "sent"


def send_slack(db: Session, msg: Message, client: httpx.Client) -> str:
    url = get_setting(db, "slack_webhook_url")
    if not url:
        return "off"
    # Slack reads <...> as links and mentions, and alert titles can hold text from a scanned site.
    text = msg.body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    r = client.post(url, json={"text": text})
    r.raise_for_status()
    return "sent"


def send_discord(db: Session, msg: Message, client: httpx.Client) -> str:
    url = get_setting(db, "discord_webhook_url")
    if not url:
        return "off"
    # allowed_mentions: no text in an alert can ping @everyone.
    payload = {"content": msg.body[:DISCORD_LIMIT], "allowed_mentions": {"parse": []}}
    r = client.post(url, json=payload)
    r.raise_for_status()
    return "sent"


def send_teams(db: Session, msg: Message, client: httpx.Client) -> str:
    url = get_setting(db, "teams_webhook_url")  # a Workflows "Teams webhook request" address
    if not url:
        return "off"
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {"type": "TextBlock", "text": msg.title, "weight": "Bolder", "wrap": True},
            {"type": "TextBlock", "text": msg.body, "wrap": True},
        ],
    }
    attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
    r = client.post(url, json={"type": "message", "attachments": [attachment]})
    r.raise_for_status()
    return "sent"


def dedup_key(msg: Message) -> str:
    """The same key for down and back up, so back up resolves the incident down opened."""
    if msg.kind in ("app_down", "app_up"):
        return f"secflash-app-{msg.payload.get('app_id')}"
    if msg.kind in ("server_down", "server_up"):
        # By the server's page the alert links to: an admin can reword the title
        # (app.services.alert_texts). Alerts made before they linked there go by the old title.
        url = str(msg.payload.get("url") or "")
        if SERVER_PAGE in url:
            return f"secflash-server-{url.rsplit(SERVER_PAGE, 1)[1]}"
        name = msg.title.removesuffix(" is down").removesuffix(" is back up")
        return f"secflash-server-{name}"
    return f"secflash-alert-{msg.payload.get('id') or msg.title}"


def _pages(msg: Message) -> list[Message]:
    """What PagerDuty gets: an alert as it is, a bundle taken apart, so each alert in it keeps
    the key its resolve will use."""
    if msg.kind != "bundle":
        return [msg]
    return [
        Message(a["title"], a["kind"], f"{a['title']}\n\n{a['message']}".strip(), a, a["severity"])
        for a in msg.payload["alerts"]
    ]


def _page_event(key: str, msg: Message) -> dict[str, Any] | None:
    """The event for one alert, or None when it isn't worth a page."""
    event: dict[str, Any] = {"routing_key": key, "dedup_key": dedup_key(msg)}
    if msg.kind in PAGE_RESOLVES:
        return {**event, "event_action": "resolve"}
    if msg.kind == REMINDER:
        return None  # the incident its first alert opened is still open: no second page
    if msg.severity != "critical" and msg.kind not in PAGE_ALWAYS:
        return None
    payload = {
        "summary": msg.title[:1024],
        "source": "SecFlash",
        "severity": "critical",
        "custom_details": {"text": msg.body},
    }
    return {**event, "event_action": "trigger", "payload": payload}


def send_pagerduty(db: Session, msg: Message, client: httpx.Client) -> str:
    """Pages only for what can't wait: critical alerts and anything down. Back up resolves."""
    key = get_setting(db, "pagerduty_key")
    if not key:
        return "off"
    events = [event for page in _pages(msg) if (event := _page_event(key, page))]
    for event in events:
        client.post(PAGERDUTY_URL, json=event).raise_for_status()
    return "sent" if events else "skipped"


def sender(db: Session, channel: str, c: httpx.Client) -> Callable[[Message], str]:
    return {
        "email": lambda m: send_email(db, m),
        "ntfy": lambda m: send_ntfy(db, m, c),
        "telegram": lambda m: send_telegram(db, m, c),
        "webhook": lambda m: send_webhook(db, m, c),
        "slack": lambda m: send_slack(db, m, c),
        "discord": lambda m: send_discord(db, m, c),
        "teams": lambda m: send_teams(db, m, c),
        "matrix": lambda m: send_matrix(db, m, c),
        "googlechat": lambda m: send_google_chat(db, m, c),
        "pagerduty": lambda m: send_pagerduty(db, m, c),
    }[channel]
