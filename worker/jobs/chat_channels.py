"""Two team chat alert channels: Matrix (a bot user posts to one room on the homeserver a person
typed) and Google Chat (a space's incoming webhook). Each sends one message, or says "off" when
it isn't set up in Integrations. Text from a scanned site can't ping anyone on either.

Matrix, client-server API (https://spec.matrix.org/latest/client-server-api/):
PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId} with `Authorization: Bearer`,
a fresh transaction ID per message. The event is an m.notice (the msgtype for automated
messages) with the plain `body` and an `org.matrix.custom.html` `formatted_body` built only from
escaped text; `"m.mentions": {}` turns off the old push rules that pinged on @room or a name in
the body (https://spec.matrix.org/latest/client-server-api/#user-and-room-mentions). The
homeserver is a typed address: checked like a scan target (core.service_urls) and reached through
the SSRF guard pinned to its host, with no redirects and no proxy from the environment.

Google Chat (https://developers.google.com/workspace/chat/quickstart/webhooks): POST {"text": ...}
to the webhook on the fixed host chat.googleapis.com. Chat reads `<users/all>` as a mention of
everyone and `<url|text>` as a link (https://developers.google.com/workspace/chat/format-messages),
so a zero-width space after every `<` keeps that text as text.

Errors never hold the token or the webhook address (worker.jobs.http_errors names only the host).

Uses: httpx, core.service_urls, core.targets, app.services.settings.
Used by: worker.jobs (channels, deliver, digest).
"""

import html
import uuid
from typing import TYPE_CHECKING
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy.orm import Session

from app.services.settings import get_setting
from core.service_urls import (
    ServiceUrlInvalid,
    check_google_chat_url,
    check_matrix_room,
    clean_matrix_homeserver,
)
from core.targets import TargetBlocked, guarded_client

if TYPE_CHECKING:
    from worker.jobs.channels import Message

MATRIX_LIMIT = 30_000  # characters of body; an event is at most 64 KiB in all
GOOGLE_CHAT_LIMIT = 4_000
ZWSP = "​"


class ChannelBlocked(OSError):
    """The saved address can't be used (the SSRF guard refused it). An OSError, so delivery
    records it like a network error and the queue retries; the text names no token."""


def matrix_content(msg: "Message") -> dict[str, object]:
    """The m.room.message event: plain body, and HTML of the same text with the first part (the
    title) in bold. Every piece of text is escaped, so nothing in it is markup or a mention."""
    body = msg.body[:MATRIX_LIMIT]
    head, _, rest = body.partition("\n\n")
    formatted = f"<strong>{html.escape(head)}</strong>"
    if rest:
        formatted += "<br><br>" + html.escape(rest).replace("\n", "<br>")
    return {
        "msgtype": "m.notice",
        "body": body,
        "format": "org.matrix.custom.html",
        "formatted_body": formatted,
        "m.mentions": {},
    }


def matrix_client(base: str, token: str) -> httpx.Client:
    """A guarded client that reaches only the homeserver's host, with the token in a header."""
    parts = urlsplit(base)
    c = guarded_client(
        [parts.port] if parts.port else [],
        timeout=20,
        follow_redirects=False,
        only_hosts=[parts.hostname or ""],
    )
    c.headers.update({"Authorization": f"Bearer {token}", "User-Agent": "SecFlash (self-hosted)"})
    return c


def matrix_room_path(room: str, txn: str = "") -> str:
    return f"/_matrix/client/v3/rooms/{quote(room, safe='')}/send/m.room.message/{txn}"


def send_matrix(db: Session, msg: "Message", client: httpx.Client | None = None) -> str:
    """`client` is unused: the homeserver gets its own guarded client."""
    token = get_setting(db, "matrix_access_token")
    server = get_setting(db, "matrix_homeserver")
    room = get_setting(db, "matrix_room_id")
    if not (token and server and room):
        return "off"
    try:
        base = clean_matrix_homeserver(server)
        room = check_matrix_room(room)
    except ServiceUrlInvalid as exc:
        raise ChannelBlocked(str(exc)) from None
    path = matrix_room_path(room, f"secflash-{uuid.uuid4().hex}")
    try:
        with matrix_client(base, token) as c:
            c.put(f"{base}{path}", json=matrix_content(msg)).raise_for_status()
    except TargetBlocked as exc:
        raise ChannelBlocked(f"SecFlash doesn't reach that homeserver: {exc}") from None
    return "sent"


def google_chat_text(msg: "Message") -> str:
    return msg.body[:GOOGLE_CHAT_LIMIT].replace("<", "<" + ZWSP)


def send_google_chat(db: Session, msg: "Message", client: httpx.Client) -> str:
    url = get_setting(db, "googlechat_webhook_url")
    if not url:
        return "off"
    try:
        url = check_google_chat_url(url)
    except ServiceUrlInvalid as exc:
        raise ChannelBlocked(str(exc)) from None
    r = client.post(
        url,
        json={"text": google_chat_text(msg)},
        headers={"Content-Type": "application/json; charset=UTF-8"},
    )
    r.raise_for_status()
    return "sent"
