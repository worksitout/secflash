"""Tests for the Matrix and Google Chat alert channels: each one's message shape, that a mention,
@room or link in an alert can't ping anyone or become markup, the address checks (a homeserver
inside the network is refused when saved and when used, a Google Chat address must be Google's),
that a token is forgotten when its homeserver changes, that both follow the channel list, the
test alert and the weekly digest, and that no error holds a token.

Uses: respx, worker.jobs (chat_channels, deliver, digest), core.service_urls, app.services
(alerts, settings), tests.helpers. Used by: pytest.
"""

import json
import socket
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import Alert
from app.services.alerts import CHANNELS, connected_channels
from app.services.settings import SECRET_KEYS, is_set, set_setting
from core.service_urls import (
    ServiceUrlInvalid,
    check_google_chat_url,
    check_matrix_room,
    clean_matrix_homeserver,
    clean_plane_url,
)
from tests.helpers import client, setup_admin
from worker.jobs import chat_channels
from worker.jobs import deliver as deliver_job
from worker.jobs.channels import Message
from worker.main import run_one

HS = "https://matrix.acme.example"
ROOM = "!AbCd123:acme.example"
TOKEN = "syt_SECRETMATRIXTOKEN_123"
SEND = HS + "/_matrix/client/v3/rooms/%21AbCd123%3Aacme.example/send/m.room.message/"
CHAT = "https://chat.googleapis.com/v1/spaces/AAAA1234/messages?key=KEY123&token=SECRETCHAT"


def _msg(**over: object) -> Message:
    fields: dict = {
        "title": "Disk full",
        "kind": "server_health",
        "body": "Disk full\n\nOver 90% used\nhttps://x/alerts",
        "payload": {"id": 7, "app_id": None},
        "severity": "critical",
    }
    return Message(**{**fields, **over})


def _matrix(db: Session) -> None:
    set_setting(db, "matrix_homeserver", HS)
    set_setting(db, "matrix_room_id", ROOM)
    set_setting(db, "matrix_access_token", TOKEN)
    db.commit()


def _dns(monkeypatch: pytest.MonkeyPatch, inside: str = "") -> None:
    """Names under .example resolve to a public address, `inside` to a private one."""
    real = socket.getaddrinfo

    def resolve(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        if not str(name).endswith(".example"):
            return real(name, port, *a, **kw)
        ip = "10.1.2.3" if name == inside else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


# --- message shapes (no database) ---------------------------------------------------------------


def test_matrix_message_is_an_escaped_notice_that_pings_nobody() -> None:
    body = '<a href="https://evil">@room</a> & <b>x</b>\n\nsecond <script>\nline'
    content = chat_channels.matrix_content(_msg(body=body))
    assert content["msgtype"] == "m.notice"
    assert content["body"] == body  # the plain text as it is
    assert content["format"] == "org.matrix.custom.html"
    assert content["m.mentions"] == {}  # turns off the old @room and name push rules
    html = str(content["formatted_body"])
    assert html.startswith("<strong>&lt;a href=&quot;https://evil&quot;&gt;@room&lt;/a&gt;")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "<br><br>second" in html and "<br>line" in html


def test_matrix_body_is_capped() -> None:
    content = chat_channels.matrix_content(_msg(body="x" * 50_000))
    assert len(str(content["body"])) == chat_channels.MATRIX_LIMIT


def test_google_chat_text_cannot_mention_everyone_or_make_links() -> None:
    text = chat_channels.google_chat_text(_msg(body="<users/all> see <https://evil|here>"))
    assert "<users/all>" not in text and "<https://evil|" not in text
    assert text.replace("​", "") == "<users/all> see <https://evil|here>"
    long = chat_channels.google_chat_text(_msg(body="y" * 9000))
    assert len(long) == chat_channels.GOOGLE_CHAT_LIMIT


def test_address_checks() -> None:
    assert clean_matrix_homeserver("https://Matrix-Client.Matrix.org/") == (
        "https://matrix-client.matrix.org"
    )
    for bad in (
        "http://matrix.org",
        "https://127.0.0.1",
        "https://10.0.0.5",
        "https://localhost",
        "https://u:p@matrix.org",
        "https://matrix.org/?x=1",
    ):
        with pytest.raises(ServiceUrlInvalid):
            clean_matrix_homeserver(bad)
    assert clean_plane_url("") == "https://api.plane.so"
    assert check_google_chat_url(CHAT) == CHAT
    for bad in (
        "https://chat.googleapis.com.evil.example/v1/spaces/A/messages?key=1",
        "http://chat.googleapis.com/v1/spaces/A/messages?key=1",
        "https://hooks.slack.com/services/x",
    ):
        with pytest.raises(ServiceUrlInvalid):
            check_google_chat_url(bad)
    assert check_matrix_room(ROOM) == ROOM
    assert check_matrix_room("!Hash_only-v12") == "!Hash_only-v12"  # room version 12 IDs
    with pytest.raises(ServiceUrlInvalid):
        check_matrix_room("#alias:matrix.org")


def test_secrets_are_write_only_settings() -> None:
    assert {"matrix_access_token", "googlechat_webhook_url"} <= SECRET_KEYS
    assert {"matrix", "googlechat"} <= set(CHANNELS)


# --- sending ------------------------------------------------------------------------------------


def test_matrix_needs_all_three_settings(db: Session) -> None:
    assert connected_channels(db)["matrix"] is False
    set_setting(db, "matrix_access_token", TOKEN)
    assert connected_channels(db)["matrix"] is False
    with httpx.Client() as c:
        assert chat_channels.send_matrix(db, _msg(), c) == "off"
    _matrix(db)
    assert connected_channels(db)["matrix"] is True


def test_matrix_sends_with_the_token_in_a_header(db: Session) -> None:
    _matrix(db)
    with respx.mock(assert_all_called=False) as router:
        route = router.put(url__startswith=SEND).mock(
            return_value=httpx.Response(200, json={"event_id": "$e"})
        )
        assert chat_channels.send_matrix(db, _msg()) == "sent"
        assert chat_channels.send_matrix(db, _msg()) == "sent"
    first, second = route.calls[0].request, route.calls[1].request
    assert first.headers["authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in str(first.url)
    assert first.url != second.url  # a fresh transaction ID each time
    assert json.loads(first.content)["msgtype"] == "m.notice"


def test_a_saved_private_homeserver_is_refused_when_used(db: Session) -> None:
    _matrix(db)
    set_setting(db, "matrix_homeserver", "https://10.0.0.5")
    with respx.mock(assert_all_called=False) as router:
        calls = router.route().mock(return_value=httpx.Response(200))
        with pytest.raises(chat_channels.ChannelBlocked) as caught:
            chat_channels.send_matrix(db, _msg())
        assert not calls.called
    assert TOKEN not in str(caught.value)


def test_matrix_error_is_recorded_without_the_token(db: Session) -> None:
    _matrix(db)
    errors: list[str] = []
    with respx.mock(assert_all_called=False) as router:
        router.put(url__startswith=SEND).mock(
            return_value=httpx.Response(403, json={"errcode": "M_FORBIDDEN"})
        )
        with httpx.Client() as c:
            state = deliver_job.try_send(db, "matrix", _msg(), c, errors)
    assert state == "error: HTTPStatusError"
    assert errors == ["matrix: HTTP 403 from matrix.acme.example"]


@respx.mock
def test_google_chat_sends_text(db: Session) -> None:
    route = respx.post(CHAT).mock(return_value=httpx.Response(200, json={}))
    with httpx.Client() as c:
        assert chat_channels.send_google_chat(db, _msg(), c) == "off"
        set_setting(db, "googlechat_webhook_url", CHAT)
        assert connected_channels(db)["googlechat"] is True
        assert chat_channels.send_google_chat(db, _msg(), c) == "sent"
    sent = route.calls.last.request
    assert json.loads(sent.content) == {"text": "Disk full\n\nOver 90% used\nhttps://x/alerts"}
    assert sent.headers["content-type"] == "application/json; charset=UTF-8"


def test_google_chat_error_names_only_the_host(db: Session) -> None:
    set_setting(db, "googlechat_webhook_url", CHAT)
    errors: list[str] = []
    with respx.mock(assert_all_called=False) as router:
        router.post(CHAT).mock(return_value=httpx.Response(429))
        with httpx.Client() as c:
            deliver_job.try_send(db, "googlechat", _msg(), c, errors)
    assert errors == ["googlechat: HTTP 429 from chat.googleapis.com"]
    assert "SECRETCHAT" not in errors[0]


# --- settings and delivery through the app ------------------------------------------------------


def test_saving_checks_the_addresses(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _dns(monkeypatch, inside="inside.acme.example")
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"matrix_homeserver": "https://inside.acme.example"})
    assert r.status_code == 400 and "public addresses" in r.json()["detail"]
    r = c.put("/api/settings", json={"googlechat_webhook_url": "https://evil.example/x"})
    assert r.status_code == 400 and "chat.googleapis.com" in r.json()["detail"]
    r = c.put("/api/settings", json={"matrix_room_id": "general"})
    assert r.status_code == 400
    # The token first, then the homeserver: a token never sent anywhere is kept.
    assert c.put("/api/settings", json={"matrix_access_token": TOKEN}).status_code == 200
    ok = {"matrix_homeserver": HS, "matrix_room_id": ROOM}
    assert c.put("/api/settings", json=ok).status_code == 200
    db.expire_all()
    assert is_set(db, "matrix_access_token")
    out = c.get("/api/settings").json()
    assert out["secrets_set"]["matrix_access_token"] is True
    assert TOKEN not in json.dumps(out)
    # Another homeserver: the token is never sent to an address it wasn't saved for.
    moved = {"matrix_homeserver": "https://other.acme.example"}
    assert c.put("/api/settings", json=moved).status_code == 200
    db.expire_all()
    assert not is_set(db, "matrix_access_token")


def test_a_test_alert_goes_to_each_chat_channel(db: Session) -> None:
    _matrix(db)
    set_setting(db, "googlechat_webhook_url", CHAT)
    db.commit()
    c = client()
    setup_admin(c)
    with respx.mock(assert_all_called=False) as router:
        mx = router.put(url__startswith=SEND).mock(return_value=httpx.Response(200, json={}))
        gc = router.post(CHAT).mock(return_value=httpx.Response(200, json={}))
        for channel in ("matrix", "googlechat"):
            alert_id = c.post("/api/alerts/test", params={"channel": channel}).json()["id"]
            while run_one(db):
                pass
            db.expire_all()
            alert = db.get(Alert, alert_id)
            assert alert is not None and alert.delivery == {channel: "sent"}
    assert mx.call_count == 1 and gc.call_count == 1
    assert "Test alert" in json.loads(mx.calls[0].request.content)["body"]
