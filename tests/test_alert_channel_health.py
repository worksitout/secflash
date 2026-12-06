"""Tests for a dead alert channel: after a send to a connected channel ends in an error (a
deleted Discord webhook), GET /api/alerts/rules marks it last_error; a send that goes out, a
newly saved address or removing the address clears the mark; only an admin removes it, and the
address is never in the answer. A test to one channel records what really happened.

Uses: respx, tests.helpers, worker.jobs.deliver, worker.main. Used by: pytest.
"""

import contextlib

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import Alert
from tests.helpers import client, invite_user, setup_admin
from worker.jobs.deliver import deliver
from worker.main import run_one

DISCORD = "https://discord.com/api/webhooks/1/SECRETHOOK"
NTFY = "https://ntfy.example/topic"


def _channels(c: TestClient) -> dict[str, dict[str, object]]:
    r = c.get("/api/alerts/rules")
    assert r.status_code == 200, r.text
    assert "SECRETHOOK" not in r.text
    return {ch["channel"]: ch for ch in r.json()["channels"]}


def _test_one(c: TestClient, db: Session, channel: str) -> str:
    """Send the test alert to one channel, let the worker deliver it, return what it recorded."""
    a = c.post("/api/alerts/test", params={"channel": channel})
    assert a.status_code == 201, a.text
    # A failed send raises so the job is retried; the state is saved first.
    with contextlib.suppress(RuntimeError):
        deliver(db, a.json()["id"], only=channel)
    alert = db.get(Alert, a.json()["id"])
    assert alert is not None
    db.refresh(alert)
    assert list(alert.delivery) == [channel]
    return str(alert.delivery[channel])


@respx.mock
def test_a_failed_send_marks_the_channel_until_it_works_or_is_removed(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"discord_webhook_url": DISCORD, "ntfy_url": NTFY})
    assert not _channels(c)["discord"]["last_error"]
    hook = respx.post(url__startswith=DISCORD).mock(return_value=httpx.Response(404))
    respx.post(NTFY).mock(return_value=httpx.Response(200))

    assert _test_one(c, db, "discord") == "error: HTTPStatusError"
    assert _test_one(c, db, "ntfy") == "sent"
    chans = _channels(c)
    assert chans["discord"]["connected"] and chans["discord"]["last_error"]
    assert chans["ntfy"]["connected"] and not chans["ntfy"]["last_error"]

    # A send that goes out clears it.
    hook.mock(return_value=httpx.Response(204))
    assert _test_one(c, db, "discord") == "sent"
    assert not _channels(c)["discord"]["last_error"]

    # Dead again; only an admin removes the address, and then it is neither connected nor failing.
    hook.mock(return_value=httpx.Response(404))
    assert _test_one(c, db, "discord").startswith("error")
    member, _ = invite_user(c)
    assert member.put("/api/settings", json={"discord_webhook_url": ""}).status_code == 403
    assert _channels(c)["discord"]["last_error"]
    assert c.put("/api/settings", json={"discord_webhook_url": ""}).status_code == 200
    gone = _channels(c)["discord"]
    assert not gone["connected"] and not gone["last_error"]
    assert _test_one(c, db, "discord") == "off"

    # A new address starts clean: the old error was about the old one.
    c.put("/api/settings", json={"discord_webhook_url": DISCORD + "2"})
    again = _channels(c)["discord"]
    assert again["connected"] and not again["last_error"]


@respx.mock
def test_the_one_channel_test_runs_as_a_queued_job(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"discord_webhook_url": DISCORD})
    respx.post(url__startswith=DISCORD).mock(return_value=httpx.Response(204))
    a = c.post("/api/alerts/test", params={"channel": "discord"}).json()
    assert a["delivery"] == {}  # nothing yet: the worker delivers it
    while run_one(db):
        pass
    feed = c.get("/api/alerts", params={"limit": 10}).json()
    assert next(x for x in feed if x["id"] == a["id"])["delivery"] == {"discord": "sent"}


def test_members_cannot_test_a_channel(db: Session) -> None:
    c = client()
    setup_admin(c)
    member, _ = invite_user(c)
    r = member.post("/api/alerts/test", params={"channel": "discord"})
    assert r.status_code == 403
    with pytest.raises(StopIteration):
        next(x for x in c.get("/api/alerts").json() if x["kind"] == "test")
